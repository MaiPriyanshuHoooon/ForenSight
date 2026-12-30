using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Unallocated-Space Signature Carving — Gateway Review #12 (docs/decisions/unallocated-carving.md),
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
/// round 2 and have since SHIPPED (<see cref="SignatureCarver.ReassemblyOptions"/>). Free space is the DEFAULT
/// scope (--carve-unallocated), failing open to the full surface when the allocation map is unreadable;
/// --carve-whole-disk widens it to allocated space too. Still deferred: carving
/// a fragmented object whose fragments are out of order, which no signature-only engine can resolve.
/// </summary>
public sealed class CarvingModule : ICollectorModule
{
    private const string SummarySub = "Carving Summary";
    private const int MinPicturePixels = 80;                     // X-Ways recommends ~80x80; 48x48 is its absolute floor
    private const string FootprintLabel = "Carved Files";       // footprint prefix only — facts use the Recovered * sub-artifacts

    // Test seams (internal static, the ThumbnailStage idiom): the caps bill KEPT objects only.
    internal static int MaxFiles = 50_000;
    internal static long MaxTotalBytes = 5L * 1024 * 1024 * 1024;  // 5 GB kept-output ceiling
    internal static long EncryptedStopAfterBytes = 1L << 30;       // non-zero surface swept before the ciphertext early stop may fire
    internal static int EncryptedMinSamples = 256;
    internal static long ValidatorBudgetMultiplier = 4;             // H1: validators may read this many times the swept length in total
    internal static long ValidatorBudgetFloorBytes = 256L << 20;
    private const string SystemFileReason = "macOS system file (user volumes are encrypted)";
    internal static Func<CollectionContext, string, Task<CarveGuard.Result>>? GuardOverride;   // tests only: forces the guard verdict on an image target
    private const int CopyChunkBytes = 1024 * 1024;              // extraction granularity — bodies never materialize whole
    internal static long MaxHeldBodyBytes = 8L << 20;               // bodies up to this size stay in memory from the hash pass and are decoded/written from there

    // Raw surface read plus carved/ bodies written into --output.
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.VolumeScan | ModuleLoad.BulkOutput;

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
                "Carved Files was skipped because Lab Mode is off. Unallocated carving is slow, false-positive-heavy, and " +
                "filename-free; it is a Lab-tier deep-recovery pass (--lab), never the default triage path.");
            return Array.Empty<Fact>();
        }
        // Opt-in — even in Lab Mode, carving only runs when explicitly requested.
        if (!context.CarveUnallocatedOptIn)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "File carving was not run because it was not requested. Neither --carve-unallocated (free space) nor --carve-whole-disk " +
                "was set. Opt-in only (slow, heavy).");
            return Array.Empty<Fact>();
        }

        var (stream, length, elevatedRaw, opened, lengthSource) = await OpenTargetAsync(Id, context, cancellationToken);
        if (stream is null)
        {
            // A15: a MOUNTED APFS volume node (/dev/rdiskNsM)
            // refuses a raw open with EPERM EVEN AS ROOT — verified on real hardware, but only while
            // ALREADY elevated. When we are not, we genuinely don't know yet whether elevation alone would
            // have fixed it, so "re-run elevated" stays the primary advice; the container-device note is
            // added rather than substituted.
            bool isMacVolumeNode = opened is not null && context.HostOs == HostOs.MacOS && IsMacVolumeNode(opened);
            var openFailure = isMacVolumeNode && Environment.IsPrivilegedProcess
                ? $" — it resolved to raw device '{opened}', but opening that device failed. On macOS a mounted " +
                  "APFS volume node refuses raw reads even as root (verified on real hardware) — this is not a " +
                  "privilege problem, and re-running elevated will not fix it. Point --target at the container " +
                  "device instead (e.g. /dev/rdiskN, without the partition suffix). Skipped."
                : isMacVolumeNode
                    ? $" — it resolved to raw device '{opened}', but opening that device failed. A raw device " +
                      "read needs an elevated process; re-run elevated. Note: on a mounted APFS volume node this " +
                      "fails even elevated — point --target at the container device instead (e.g. /dev/rdiskN, " +
                      "without the partition suffix). Skipped."
                    : opened is null
                        ? " — it is neither a disk image/file, a raw device, nor a path whose holding volume could be " +
                          "resolved to a device. Point --target at a disk image, a block device, or a mounted volume. Skipped."
                        : $" — it resolved to raw device '{opened}', but opening that device failed. A raw device read " +
                          "needs an elevated process; re-run elevated. Skipped.";
            context.Footprint.Record(FootprintKind.Other, Id,
                $"File carving could not start: the target could not be opened. Target '{context.TargetPath}' could not be opened as a carve surface" + openFailure);
            return Array.Empty<Fact>();
        }
        await using var _ = stream;


        // Free space is the DEFAULT scope and FAILS OPEN to the full surface: an unreadable allocation map must
        // never quietly shrink the recovery surface, because a partial scan and a clean scan produce the
        // same "N objects carved" line.
        // The map is read either way: even in full-surface mode its CLUSTER SIZE is what lets fragment
        // reassembly step on real allocation boundaries instead of a guess. Whole-disk scope is opt-in.
        var freeSpace = AllocationMap.Read(stream, length);
        var scanExtents = !context.CarveWholeDisk && freeSpace.Recognised ? freeSpace.Extents : null;

        // A caveat is a statement about the SURFACE, not a refusal — it holds in full-surface scope too
        // (e.g. the APFS "this container's free space may be ciphertext" disclosure), so it is recorded
        // unconditionally and separately from the scope line below.
        if (!string.IsNullOrEmpty(freeSpace.Caveat))
            context.Footprint.Record(FootprintKind.Other, Id, freeSpace.Caveat);

        // Apple Silicon encrypts the Data volume from first use, so not even free space there can hold a readable user file.
        var alwaysEncrypted = elevatedRaw && OperatingSystem.IsMacOS() && System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64;
        if (freeSpace.OnlySystemReadable)
            context.Footprint.Record(FootprintKind.Other, Id,
                "User files cannot be carved from this disk. The volumes that hold user data are encrypted, and the only readable volumes belong to macOS itself, so a carved file here is a macOS file. " +
                (alwaysEncrypted ? "Every carved file is left out" : "Carved files in space still in use are left out; files in free space are kept, because they can date from before encryption was turned on") +
                " and counted in the Carving Summary. A file on a known-bad hash list is always kept. Deleted user files on this Mac are covered by Trash, snapshots and application databases instead.");

        context.Footprint.Record(elevatedRaw ? FootprintKind.Elevation : FootprintKind.Other, Id,
            // N4 (security audit 2026-09-29): the surface length's SOURCE — Stream.Length, Seek(End), or
            // an OS ioctl — is disclosed alongside the number itself, since a raw ioctl answer carries a
            // different trust level than the filesystem simply reporting a file's own size.
            $"The disk was read for carving in one sweep. Streaming {(length > 0 ? $"{length:N0} bytes (length via {lengthSource})" : $"the full surface (size {lengthSource})")} " +
            $"of '{opened}'{(opened == context.TargetPath ? "" : $" (resolved from --target '{context.TargetPath}')")}" +
            (elevatedRaw ? "; raw device read (elevated) — read-only, no atime mutation" : "") +
            ". Sliding-window scan; every candidate is accepted only after a full structural decode, so objects " +
            "spanning window boundaries are validated whole. " +
            (scanExtents is not null
                ? $"scope: free space only (--carve-unallocated) — allocation map read as {freeSpace!.Reason}, " +
                  $"{scanExtents.Count:N0} free extent(s) totalling {freeSpace.TotalBytes:N0} bytes " +
                  $"({(length > 0 ? 100.0 * freeSpace.TotalBytes / length : 0):F1}% of the surface). Allocated " +
                  "clusters, file slack and volume slack were not scanned; an object spanning two free extents " +
                  "recovers only its first fragment. Use --carve-whole-disk to scan allocated space too."
                : !context.CarveWholeDisk
                    ? $"scope: full surface — --carve-unallocated asks for free space only, but the allocation map " +
                      $"could not be read ({freeSpace!.Reason}), so the carve fell back to scanning the whole disk " +
                      "rather than guessing at a subset. Nothing was skipped; allocated files will be re-found too."
                    : "scope: full surface (--carve-whole-disk) — allocated clusters, file slack and volume slack " +
                      "were scanned as well as free space.") +
            $" The volume's allocation map was read either way, for its cluster size ({(freeSpace.ClusterBytes > 0 ? $"{freeSpace.ClusterBytes:N0} bytes" : "unavailable — a 4,096-byte default is assumed")}), " +
            "which is the step size fragment reassembly searches on. Carved bodies + SHA-256/MD5 written " +
            "only to --output/carved/, never the target.");

        // Rule 1: REFUSE before any directory exists. Only a raw device can be overwritten by writes to --output.
        if (elevatedRaw || GuardOverride is not null)
        {
            var guard = GuardOverride is { } over ? await over(context, opened!) : await CarveGuard.CheckAsync(Id, context, opened!, cancellationToken);
            if (guard.Refuse)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"File carving was refused so the evidence disk is not overwritten. Carving refused: {guard.Reason}. Writing carved bodies to the evidence device would overwrite the free " +
                    "space being recovered, and 30% of one Linux carve was ForenSight re-finding its own output. " +
                    "Re-run with --output on other media (e.g. the ForenSight USB). Nothing was carved and no carved/ folder was created.");
                var refused = new Fact(Id, SummarySub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["surface_verdict"] = "refused — output on the evidence device",
                    ["detail"] = guard.Reason,
                });
                context.PublishFacts(new[] { refused });
                return new[] { refused };
            }
            context.Footprint.Record(FootprintKind.Other, Id, $"The output folder was checked and is safe for carving. Output guard passed — {guard.Reason}.");
        }
        else
            context.Footprint.Record(FootprintKind.Other, Id,
                $"The output-folder check was not needed because the target is a disk image file. '{opened}' is a regular file (a disk image), which writes to --output cannot overwrite. A device node under any spelling or link is guarded instead.");

        var carvedDir = Path.Combine(context.OutputDirectory, "carved");
        if (CarvedDirIsLinkOrFile(carvedDir))
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"File carving was refused: the carved folder is a link. Carving refused: '{carvedDir}' already exists as a symbolic link, junction or non-directory, so carved bodies would be written wherever it points. " +
                "Remove it or choose an empty --output. Nothing was carved and nothing was written.");
            var linkRefused = new Fact(Id, SummarySub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["surface_verdict"] = "refused — carved/ is a link",
                ["detail"] = $"'{carvedDir}' is a link or not a directory",
            });
            context.PublishFacts(new[] { linkRefused });
            return new[] { linkRefused };
        }
        Directory.CreateDirectory(carvedDir);

        // Known-good / known-bad sidecar sets, loaded once; a known-bad hash is the only thing any analyzer can score a carve on.
        using var matcher = HashMatcher.Load(context.SidecarBaseDirectory, context.Footprint, null, Id);
        matcher.DiscloseMemoryFootprint(context.Footprint, Id);
        if (!matcher.HasAnySets)
            context.Footprint.Record(FootprintKind.Other, Id,
                "Known files were not filtered out of the carved results. No known-good or known-bad hashset on the sidecar — known-file filtering was not applied; " +
                "OS/application files re-found in free space are not removed by hash.");

        var rows = new List<Dictionary<string, string?>>();                    // buffered: dedupe must update the first row
        var firstBySha = new Dictionary<string, (Dictionary<string, string?> Row, List<long> Others)>(StringComparer.Ordinal);
        var relevance = new Dictionary<string, Dictionary<string, int>>(StringComparer.Ordinal);   // format -> reason -> count
        var keptBy = new Dictionary<string, int>(StringComparer.Ordinal);
        long keptBytes = 0;
        // Cluster size comes from the allocation map when we have one — fragment boundaries only ever
        // fall on an allocation unit, so a wrong guess just costs candidates, never correctness.
        var reassembly = freeSpace.ClusterBytes > 0
            ? SignatureCarver.ReassemblyOptions.Default with { ClusterSize = freeSpace.ClusterBytes }
            : SignatureCarver.ReassemblyOptions.Default;

        // W-CARVE-BUDGET: the furthest offset the sweep actually reached, kept so the footprint can state real coverage.
        long scannedTo = 0;
        var stats = new SignatureCarver.CarveStats { EarlyStopMinNonZeroBytes = EncryptedStopAfterBytes, MinSamples = EncryptedMinSamples };
        long budgetBasis = scanExtents is not null ? freeSpace.TotalBytes : length;
        stats.ValidatorBudgetBytes = ValidatorBudget(budgetBasis);
        void OnScanned(long offset)
        {
            scannedTo = Math.Max(scannedTo, offset);
            var pct = length > 0 ? $" — {100.0 * offset / length:F1}% of the surface" : "";
            context.Progress.SetActivity($"scanning 0x{offset:x}{pct}, {stats.TotalValidated:N0} validated, {rows.Count:N0} kept");
        }
        void Drop(string fmt, string reason)
        {
            if (!relevance.TryGetValue(fmt, out var d)) relevance[fmt] = d = new(StringComparer.Ordinal);
            d[reason] = d.GetValueOrDefault(reason) + 1;
        }

        // Probe only at cluster starts inside free extents; with no map (or a whole-disk sweep) 512-byte sectors.
        long strideBytes = scanExtents is not null && freeSpace.ClusterBytes > 0 ? freeSpace.ClusterBytes : SignatureCarver.SectorBytes;
        // Caps bill KEPT objects only (the engine is uncapped), so icons and garbage can never spend the budget.
        var hits = scanExtents is not null
            ? SignatureCarver.Carve(stream, scanExtents, SignatureCarver.DefaultSignatures(), int.MaxValue, long.MaxValue,
                                    reassembly: reassembly, onScanned: OnScanned, ct: cancellationToken,
                                    strideBytes: strideBytes, stats: stats)
            : SignatureCarver.Carve(stream, length, SignatureCarver.DefaultSignatures(), int.MaxValue, long.MaxValue,
                                    reassembly: reassembly, onScanned: OnScanned, ct: cancellationToken,
                                    strideBytes: strideBytes, stats: stats);

        var monograms = new List<(long Offset, int W, int H, string Hex, string Sha)>();   // metadata trail for dropped contact tiles
        int reassembled = 0;
        bool cappedOut = false;
        string? writeFailure = null, loopFailure = null;
        OperationCanceledException? cancelled = null;
        // Phase timers (Stopwatch ticks) + byte counters for the one phase-split footprint line below.
        long scanTicks = 0, hashTicks = 0, nsrlTicks = 0, decodeTicks = 0, writeTicks = 0;
        long hashPassBytes = 0, writtenBytes = 0, heldBodies = 0, reReadBodies = 0, reReadBytes = 0;
        var held = new BodyBuffer();
        long Now() => System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            using var hitEnum = hits.GetEnumerator();
            while (true)
            {
                var scanStart = Now();
                var more = hitEnum.MoveNext();   // the lazy engine does the sweep + structural validation inside MoveNext
                scanTicks += Now() - scanStart;
                if (!more) break;
                var hit = hitEnum.Current;
                cancellationToken.ThrowIfCancellationRequested();
                var fmt = hit.Signature.Name;
                var ext = hit.Verdict.Extension ?? hit.Signature.Extension;
                var fragments = hit.Fragments ?? new[] { (hit.Offset, (long)hit.Length) };

                // Step 1: hash the body read-only (nothing is written until it is known to be kept).
                // Bodies <= MaxHeldBodyBytes stay in `held` so the decode and the write below never re-read the surface.
                string sha, md5; long hashed;
                var hashStart = Now();
                try { var h = await ExtractAsync(stream, fragments, null, cancellationToken, held); (sha, md5, hashed) = (h.Sha, h.Md5, h.Written); }
                catch (IOException) { Drop(fmt, "unreadable when hashed"); continue; }
                finally { hashTicks += Now() - hashStart; }
                hashPassBytes += hashed;
                if (held.Held) heldBodies++;

                // Step 2: known-bad overrides every relevance drop; known-good is dropped before anything is written.
                var nsrlStart = Now();
                var verdict = matcher.MatchFact(new Fact(Id, SummarySub, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["sha256"] = sha, ["md5"] = md5 }));
                nsrlTicks += Now() - nsrlStart;
                bool knownBad = verdict.Outcome == HashMatchOutcome.KnownBad;
                if (verdict.Outcome == HashMatchOutcome.Suppressed) { Drop(fmt, $"known-good hash ({verdict.SetName})"); continue; }

                var group = GroupFor(ext);
                bool picture = group == "Recovered Pictures" && hit.Verdict.Width > 0 && hit.Verdict.Height > 0;
                if (!knownBad && picture && PictureDropReason(fmt, hit.Verdict) is { } pictureDrop) { Drop(fmt, pictureDrop); continue; }
                if (!knownBad && ContentDropReason(hit.Verdict) is { } contentDrop) { Drop(fmt, contentDrop); continue; }
                if (!knownBad && freeSpace.OnlySystemReadable && (alwaysEncrypted || !AllocationMap.RangeIsFree(freeSpace.Extents, hit.Offset, 1))) { Drop(fmt, SystemFileReason); continue; }
                var decodeStart = Now();
                var monogramBg = !knownBad && picture ? MonogramColour(stream, fragments, hit.Verdict, held) : null;
                decodeTicks += Now() - decodeStart;
                if (monogramBg is { } bg)
                {
                    Drop(fmt, MonogramReason);
                    monograms.Add((hit.Offset, hit.Verdict.Width, hit.Verdict.Height, bg, sha));
                    continue;
                }

                // Step 3: the same bytes seen again are one object — the first row carries the count and the other offsets.
                if (!knownBad && firstBySha.TryGetValue(sha, out var first))
                {
                    Drop(fmt, "duplicate");
                    first.Others.Add(hit.Offset);
                    first.Row["occurrence_count"] = (first.Others.Count + 1).ToString();
                    first.Row["other_offsets"] = string.Join(", ", first.Others.Take(100).Select(o => "0x" + o.ToString("x")))
                                                 + (first.Others.Count > 100 ? $", …+{first.Others.Count - 100} more" : "");
                    continue;
                }

                // Kept: write the body, then the fact.
                var fileName = $"{hit.Offset:x}_{fmt.Replace(' ', '_').Replace('/', '-')}" + (hit.IsReassembled ? "_reassembled" : "") + $".{ext}";
                var outPath = Path.Combine(carvedDir, fileName);
                string wSha, wMd5; long written;
                var writeStart = Now();
                try
                {
                    if (held.Held) (wSha, wMd5, written) = await WriteHeldAsync(held, sha, md5, outPath, cancellationToken);
                    else
                    {
                        reReadBodies++;
                        (wSha, wMd5, written) = await ExtractAsync(stream, fragments, outPath, cancellationToken);
                        reReadBytes += written;
                    }
                }
                catch (OutputNameTakenException) { Drop(fmt, "output name already existed"); continue; }   // CreateNew never follows a planted link or truncates a stale file
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException)
                {
                    try { File.Delete(outPath); } catch (Exception del) when (del is IOException or UnauthorizedAccessException) { }   // never leave a partial body no fact lists
                    if (ex is OperationCanceledException) throw;
                    writeFailure = $"{ex.GetType().Name}: {ex.Message}";
                    break;
                }
                finally { writeTicks += Now() - writeStart; }
                writtenBytes += written;
                if (hit.IsReassembled) reassembled++;
                if (written < hit.Length)
                    context.Footprint.Record(FootprintKind.Other, Id,
                        $"One carved file is incomplete. The object at 0x{hit.Offset:x} was cut short — {written:N0} of {hit.Length:N0} bytes " +
                        "readable before the surface ended. The carved body is incomplete and its hashes cover only " +
                        "the bytes actually recovered.");

                var row = new Dictionary<string, string?>
                {
                    ["format"] = fmt,
                    ["relative_path"] = Path.GetRelativePath(context.OutputDirectory, outPath),
                    ["size_bytes"] = written.ToString(),
                    ["offset"] = "0x" + hit.Offset.ToString("x"),
                    ["sha256"] = wSha,
                    ["md5"] = wMd5,
                    ["_group"] = group,
                };
                if (picture) row["dimensions"] = $"{hit.Verdict.Width} × {hit.Verdict.Height}";
                var exifStart = Now();
                var exif = fmt == "JPEG image" ? ExifSummary(stream, hit, held) : null;
                decodeTicks += Now() - exifStart;
                if (exif is (var camera, var taken))
                {
                    if (camera is not null) row["camera"] = camera;
                    if (taken is not null) row["taken"] = taken;
                }
                if (hit.Verdict.Detail is not null) row["contents"] = hit.Verdict.Detail;
                if (hit.Verdict.Executables is not null) row["executables_inside"] = hit.Verdict.Executables;
                if (hit.Verdict.OriginalName is not null) row["name_inside_file"] = hit.Verdict.OriginalName;
                if (hit.Verdict.ModifiedUtc is { } mod) row["compressed_on"] = mod.ToString("yyyy-MM-dd HH:mm:ss") + " UTC";
                if (hit.IsReassembled)
                {
                    // A reassembled body is NOT the same class of evidence as a contiguous one; the join was confirmed by the format's CRC-32.
                    row["reassembled"] = "true";
                    row["fragment_offsets"] = string.Join(" + ", fragments.Select(f => $"0x{f.Item1:x}[{f.Item2}]"));
                }
                if (knownBad) row["hash_match"] = verdict.SetName ?? verdict.Note ?? "known-bad";

                rows.Add(row);
                if (!knownBad) firstBySha[sha] = (row, new List<long>());
                keptBy[fmt] = keptBy.GetValueOrDefault(fmt) + 1;
                keptBytes += written;
                context.Progress.SetActivity(length > 0
                    ? $"kept {fmt} at 0x{hit.Offset:x} — {100.0 * hit.Offset / length:F1}% of the surface, {rows.Count:N0} kept"
                    : $"kept {fmt} at 0x{hit.Offset:x}, {rows.Count:N0} kept");
                context.Progress.ReportItems();

                if (rows.Count >= MaxFiles || keptBytes >= MaxTotalBytes) { cappedOut = true; break; }
            }
        }
        catch (OperationCanceledException oce) { cancelled = oce; }   // published below, THEN rethrown: bodies already written must stay referenced
        catch (Exception ex) when (ex is not OperationCanceledException)   // any failure still takes the publish tail, so written bodies keep their facts
        {
            loopFailure = $"{ex.GetType().Name}: {ex.Message}";
        }

        if (monograms.Count > 0)
        {
            const int MaxListed = 500;
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Generated letter pictures were removed from picture review: {monograms.Count:N0} generated letter tile(s) (contact monogram). They were not written to carved/; " +
                $"their metadata follows ({Math.Min(MaxListed, monograms.Count):N0} of {monograms.Count:N0} listed" + (monograms.Count > MaxListed ? ", the rest omitted" : "") + ").");
            foreach (var m in monograms.Take(MaxListed))
                context.Footprint.Record(FootprintKind.Other, Id, $"A generated letter picture was left out. The monogram tile at 0x{m.Offset:x}, {m.W} × {m.H}, background {m.Hex}, sha256 {m.Sha}.");
        }

        // ---- verdict on the surface itself (rule 6) --------------------------------------------------------
        double zeroPct = stats.TotalBlocks > 0 ? 100.0 * stats.ZeroBlocks / stats.TotalBlocks : 0;
        double highPct = stats.EntropySamples > 0 ? 100.0 * stats.HighEntropySamples / stats.EntropySamples : 0;
        // Free-space mode sweeps extents, so offsets say nothing about coverage: use the bytes actually stepped over and "enumeration finished".
        bool extentMode = scanExtents is not null;
        string? stopReason = cancelled is not null ? "cancelled before the sweep finished"
            : writeFailure is not null ? $"output write failed ({writeFailure})"
            : loopFailure is not null ? $"unexpected failure ({loopFailure})"
            : stats.StoppedOnBudget ? $"validator read budget exhausted ({stats.ValidatorBytesRead:N0} of {stats.ValidatorBudgetBytes:N0} byte(s) read by validators after {stats.TotalValidated:N0} validated object(s) — crafted headers can make every candidate read tens of MB)"
            : null;
        bool sweptToEnd = stopReason is null && (extentMode ? !cappedOut && !stats.StoppedAsEncrypted
                                                              : length <= 0 || scannedTo >= length - SignatureCarver.DefaultWindowBytes);
        string surfaceVerdict =
            stats.StoppedAsEncrypted || (stats.LooksEncrypted && stats.TotalValidated == 0) ? "encrypted"
            : zeroPct >= 50 ? "mostly zeros"
            : stats.EntropySamples < stats.MinSamples ? "insufficient sample"
            : "readable";
        double sweptPct = extentMode ? (freeSpace.TotalBytes > 0 ? Math.Min(100.0, 100.0 * stats.BytesSwept / freeSpace.TotalBytes) : 100.0)
                        : length > 0 ? 100.0 * Math.Min(scannedTo, length) / length : 0;
        var coverage = extentMode
            ? $"{sweptPct:F2}% of the free space ({Math.Min(stats.BytesSwept, freeSpace.TotalBytes):N0} of {freeSpace.TotalBytes:N0} byte(s) stepped over)"
            : length > 0
                ? $"{sweptPct:F2}% of the surface ({scannedTo:N0} of {length:N0} byte(s))"
                : $"{scannedTo:N0} byte(s) (the device reported no length, so coverage is unknowable)";
        if (stopReason is not null)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"File carving stopped early. Carving stopped: {stopReason} — the {rows.Count:N0} object(s) already kept are listed, any partial body was deleted, and the rest of the surface was not carved." +
                (writeFailure is not null ? " Free space on --output (or a read error on the surface) is the usual cause; re-run with more room." : ""));
        if (stats.ValidatorFailures > 0)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"{stats.ValidatorFailures:N0} carving candidates were dropped. Their validator failed (out of memory or an internal error on hostile bytes); the run continued.");

        if (surfaceVerdict == "encrypted")
            context.Footprint.Record(FootprintKind.Other, Id,
                $"The free space looks encrypted, so carving found little. The free space reads as ciphertext: {highPct:F1}% of {stats.EntropySamples:N0} sampled non-zero blocks have >7.9 bits/byte " +
                $"entropy and no header validated in the first {stats.BytesSwept / (double)(1L << 30):F2} GiB swept. This is what an encrypted volume looks like " +
                "without its key (BitLocker, FileVault, and Apple-silicon/T2 APFS, which is encrypted even with FileVault off). Carving cannot recover " +
                $"content from it. The scan {(stats.StoppedAsEncrypted ? $"stopped at {sweptPct:F1}% of the surface" : "covered the whole surface")}, and " +
                $"{rows.Count:N0} object(s) were carved. That is a property of the surface, not evidence that nothing was deleted. " +
                "Carve a decrypted image or the unlocked volume instead.");
        else if (surfaceVerdict == "mostly zeros")
            context.Footprint.Record(FootprintKind.Other, Id, ZeroFootprint(stats.ZeroBlocks, stats.TotalBlocks, rows.Count));

        // ---- found → validated → relevant → kept, per format; found = Σ drops + kept (rule 7) --------------------
        var summary = new List<Dictionary<string, string?>>();
        foreach (var (fmt, fc) in stats.Formats.OrderByDescending(e => e.Value.Found))
        {
            var rel = relevance.GetValueOrDefault(fmt) ?? new Dictionary<string, int>();
            int dup = rel.GetValueOrDefault("duplicate");
            int notRelevant = rel.Where(r => r.Key != "duplicate").Sum(r => r.Value);
            int kept = keptBy.GetValueOrDefault(fmt);
            int relevant = fc.Validated - notRelevant;
            string Reasons(IEnumerable<KeyValuePair<string, int>> e) => string.Join(", ", e.OrderByDescending(d => d.Value).Select(d => $"{d.Value:N0} {d.Key}"));
            var invalid = fc.Drops.Select(d => new KeyValuePair<string, int>(DropLabel(d.Key), d.Value)).ToList();
            var why = invalid.Concat(rel).ToList();
            context.Footprint.Record(FootprintKind.Other, Id,
                $"{FootprintLabel}: {fmt}: {fc.Found:N0} candidates found, {kept:N0} kept. {fc.Found:N0} cluster-aligned header(s) found → {fc.Validated:N0} validated" +
                (invalid.Count > 0 ? $" ({Reasons(invalid)} dropped)" : "") +
                $" → {relevant:N0} relevant" + (notRelevant > 0 ? $" ({Reasons(rel.Where(r => r.Key != "duplicate"))} dropped)" : "") +
                $" → {kept:N0} kept" + (dup > 0 ? $" ({dup:N0} duplicate)" : "") + ".");
            summary.Add(new Dictionary<string, string?>
            {
                ["format"] = fmt,
                ["headers_found"] = fc.Found.ToString(),
                ["failed_validation"] = fc.Dropped.ToString(),
                ["not_relevant"] = notRelevant.ToString(),
                ["duplicates"] = dup.ToString(),
                ["kept"] = kept.ToString(),
                ["why_dropped"] = why.Count == 0 ? "nothing dropped" : Reasons(why),
            });
        }
        var surfaceRow = new Dictionary<string, string?>
        {
            ["surface_verdict"] = surfaceVerdict,
            ["zero_percent"] = zeroPct.ToString("F1"),
            ["high_entropy_percent"] = highPct.ToString("F1"),
            ["swept_percent"] = sweptPct.ToString("F1"),
            ["stride_bytes"] = strideBytes.ToString(),
        };
        if (stopReason is not null) surfaceRow["detail"] = $"stopped: {stopReason}";
        summary.Add(surfaceRow);

        context.Footprint.Record(FootprintKind.Other, Id,
            $"{FootprintLabel}: only aligned positions on the disk were checked for file starts. Headers are checked only at {strideBytes:N0}-byte steps ({(strideBytes == SignatureCarver.SectorBytes ? "sector" : "cluster")} starts); an object that does not " +
            "start on such a boundary is never checked (unaligned hits are almost always false)." +
            (extentMode && strideBytes != SignatureCarver.SectorBytes ? " Free extents whose length is not a whole number of clusters (and unpartitioned gaps) are checked at 512-byte steps instead. " : " ") +
            "Formats not carved (no sound structural validator): " + string.Join("; ", SignatureCarver.DroppedFormats) + ".");

        context.Footprint.Record(FootprintKind.Other, Id,
            $"{rows.Count:N0} carved files were kept and saved to '{carvedDir}'" +
            (reassembled > 0
                ? $", of which {reassembled} were reassembled from non-adjacent fragments (bifragment carve). " +
                  "Every reassembly was confirmed by the format's own CRC-32 before being kept."
                : ". No object required reassembly.") +
            " Formats carrying no checksum able to confirm a join (everything except PNG) are never stitched — for those a fragmented file still recovers only its " +
            "first fragment, which is a deliberate refusal to fabricate, not a gap in coverage." +
            $" surface swept: {coverage}." +
            (cappedOut ? $" run stopped at A cap ({MaxFiles:N0} kept objects / {MaxTotalBytes:N0} kept bytes)." : "") +
            (stats.StoppedAsEncrypted
                ? " The sweep stopped early on purpose: the surface read as ciphertext (see the encrypted-surface line above)."
                : !sweptToEnd && !cappedOut
                    ? " the scan did not reach the end of the surface — everything past the swept offset above " +
                      "was not looked at, and absence of a result beyond it means nothing. Re-run against the " +
                      "unscanned remainder, or narrow the surface, before treating this carve as complete."
                    : cappedOut
                        ? " the scan stopped at the cap — everything past the swept offset above was not looked at."
                        : ""));

        double Sec(long ticks) => (double)ticks / System.Diagnostics.Stopwatch.Frequency;
        context.Footprint.Record(FootprintKind.Other, Id,
            $"Time spent carving, by step. Carving timing: sweep+structural validation {Sec(scanTicks):0.0}s (time spent inside the carver's own listing), " +
            $"hash pass {Sec(hashTicks):0.0}s ({hashPassBytes:N0} byte(s) read and SHA-256/MD5 hashed across every validated object, kept or dropped), " +
            $"known-file (NSRL/hashset) lookup {Sec(nsrlTicks):0.0}s, picture/EXIF decode {Sec(decodeTicks):0.0}s, write {Sec(writeTicks):0.0}s " +
            $"({writtenBytes:N0} byte(s) written to '{carvedDir}'). {heldBodies:N0} object(s) of {MaxHeldBodyBytes / (1024 * 1024)} MB or less were held in memory from the hash pass and decoded/written from it " +
            $"with no second read of the surface; {reReadBodies:N0} larger kept object(s) were read a second time to be written ({reReadBytes:N0} byte(s) re-read). " +
            "Phases are wall-clock and the sweep phase includes the raw device reads it performs; the sum is slightly below total module time (summary building, disclosure).");

        // N5 (security audit 2026-09-29): a raw device's block-aligning layer silently retries and
        // sometimes gives up — disclose both, and the cause, rather than let a mid-disk I/O error look
        // identical to a clean scan that simply reached the end of a shorter device.
        if (stream is AlignedDeviceStream ads && (ads.RecoveredChunkCount > 0 || ads.AbandonedChunkCount > 0))
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Some disk reads were retried in smaller pieces. The raw-device read layer recovered {ads.RecoveredChunkCount:N0} chunk read(s) by " +
                "halving an in-bounds-but-refused request, and abandoned " +
                $"{ads.AbandonedChunkCount:N0} chunk read(s) entirely (refused even a single {ads.BlockSize:N0}-byte " +
                "block)." +
                (ads.AbandonedChunkCount > 0
                    ? $" An abandoned chunk ends the surface early at that offset, mid-disk — not necessarily at " +
                      $"the device's true end — and is exactly the failure mode the surface swept figure above would " +
                      $"otherwise hide: the scan would look complete. Last I/O failure: \"{ads.LastReadFailureReason}\"."
                    : ""));

        // One publish at the end: dedupe updates the first row, so a row is final only once the sweep is over.
        var facts = BuildFacts(rows, summary);
        context.PublishFacts(facts);
        if (cancelled is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(cancelled).Throw();
        return facts;
    }

    private static List<Fact> BuildFacts(List<Dictionary<string, string?>> rows, IReadOnlyList<Dictionary<string, string?>> summary)
    {
        var facts = new List<Fact>(rows.Count + summary.Count);
        foreach (var r in rows)
        {
            var group = r["_group"]!;
            r.Remove("_group");
            facts.Add(new Fact("crossplatform.carving", group, FactClassification.SystemContextMetric, r));
        }
        foreach (var r in summary) facts.Add(new Fact("crossplatform.carving", SummarySub, FactClassification.SystemContextMetric, r));
        return facts;
    }

    // Sub-artifact group by what an investigator opens the file as, not by the carve signature.
    internal static string GroupFor(string ext) => ext switch
    {
        "jpg" or "png" or "gif" or "bmp" => "Recovered Pictures",
        "pdf" or "docx" or "xlsx" or "pptx" or "odt" or "ods" or "odp" or "epub" => "Recovered Documents",
        "sqlite" => "Recovered Databases",
        "wav" => "Recovered Media",
        _ => "Recovered Archives",
    };

    // Windows shell icon edge lengths above the 80 px floor (Start/tile/asset sizes): a SQUARE non-JPEG at one of these is an icon.
    private static readonly HashSet<int> IconSizes = new() { 80, 88, 96, 100, 110, 120, 128, 132, 142, 150, 176, 180, 188, 200, 210, 225, 256 };

    // MSIX asset sizes: bases 24/44/50/71/150/310 (+310x150, 620x300) at scales 1, 1.25, 1.5, 2, 4; a TRANSPARENT picture at one of these is an app tile/logo.
    private static readonly HashSet<(int, int)> AppTileSizes = new[] { 24, 30, 36, 44, 48, 50, 55, 62, 66, 71, 75, 88, 89, 96, 100, 106, 142, 150, 176, 188, 200, 225, 284, 300, 310, 388, 465, 600, 620, 1240 }
        .Select(n => (n, n)).Concat(new[] { (310, 150), (388, 188), (465, 225), (620, 300), (775, 375), (930, 450), (1240, 600), (2480, 1200) }).ToHashSet();

    internal const string MonogramReason = "generated letter tile (contact monogram)";

    /// <summary>Background hex when a square picture (side 80..256) is a generated letter tile: one saturated colour covers >= 85%. Any decode failure means null (keep).</summary>
    internal static string? MonogramColour(Stream source, IReadOnlyList<(long, long)> fragments, FormatStructure.Verdict v, BodyBuffer? held = null)
    {
        if (v.Width != v.Height || v.Width > 256) return null;
        try
        {
            long total = fragments.Sum(f => f.Item2);
            if (total <= 0 || total > (1 << 20)) return null;
            var buf = new byte[total];
            if (held is { Held: true })
            {
                // Held body from the hash pass: a short body means the surface ended early, which the re-read path also treated as keep.
                if (held.Length != total) return null;
                Buffer.BlockCopy(held.Data, 0, buf, 0, (int)total);
            }
            else
            {
                int n = 0;
                foreach (var (off, len) in fragments)
                {
                    source.Seek(off, SeekOrigin.Begin);
                    int got = 0, r;
                    while (got < len && (r = source.Read(buf, n + got, (int)len - got)) > 0) got += r;
                    if (got < len) return null;
                    n += got;
                }
            }
            using var img = SixLabors.ImageSharp.Image.Load<SixLabors.ImageSharp.PixelFormats.Rgb24>(buf);
            var buckets = new int[4096];
            img.ProcessPixelRows(acc =>
            {
                for (int y = 0; y < acc.Height; y++)
                    foreach (var p in acc.GetRowSpan(y)) buckets[((p.R >> 4) << 8) | ((p.G >> 4) << 4) | (p.B >> 4)]++;
            });
            int best = Array.IndexOf(buckets, buckets.Max());
            int cr = ((best >> 8) << 4) + 8, cg = (((best >> 4) & 15) << 4) + 8, cb = ((best & 15) << 4) + 8;
            if (Math.Min(cr, Math.Min(cg, cb)) > 215 || Math.Max(cr, Math.Max(cg, cb)) < 40) return null;   // near-white / near-black backdrops are logos, not tiles
            long near = 0;
            img.ProcessPixelRows(acc =>
            {
                for (int y = 0; y < acc.Height; y++)
                    foreach (var p in acc.GetRowSpan(y))
                        if (Math.Abs(p.R - cr) <= 24 && Math.Abs(p.G - cg) <= 24 && Math.Abs(p.B - cb) <= 24) near++;
            });
            return near * 100 >= 85L * img.Width * img.Height ? $"#{cr:X2}{cg:X2}{cb:X2}" : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }   // untrusted bytes: never drop on a failure
    }

    /// <summary>Why a gzip/zip/wav is machinery rather than a person's file, or null (validator-decoded facts only; executable-bearing archives never qualify).</summary>
    internal static string? ContentDropReason(FormatStructure.Verdict v) =>
        v.SiriCatalog ? "Siri asset catalog (macOS)"
        : v.WebCache ? "web response / script cache (gzip, no stored name)"
        : v.AppPackage ? "application component package"
        : IsRotatedSystemText(v) ? "rotated system log / man page"
        : v.Seconds is < 3 ? "UI sound (under 3 s)" : null;

    // Explicit OS log-rotation / doc names only; man stems carry no dot so a user's notes.txt.1 never matches.
    private static readonly System.Text.RegularExpressions.Regex SystemTextName = new(
        @"^(?:(?:dmesg|syslog|messages|kern\.log|auth\.log|daemon\.log|dpkg\.log|alternatives\.log|Xorg\.\d+\.log|wtmp|btmp)(?:\.\d+)?|[A-Za-z0-9_+\-]+\.[1-9][a-z]*|changelog.*|NEWS.*)$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static bool IsRotatedSystemText(FormatStructure.Verdict v) =>
        v.Detail == "text" && v.OriginalName is { Length: > 0 } n && SystemTextName.IsMatch(Path.GetFileName(n.Replace('\\', '/')));

    /// <summary>Why a picture is machinery rather than a person's photo, or null. By pixel size, never byte size.</summary>
    internal static string? PictureDropReason(string format, FormatStructure.Verdict v)
    {
        if (Math.Min(v.Width, v.Height) < MinPicturePixels) return $"picture under {MinPicturePixels} px";
        bool iconCandidate = v.Width == v.Height && v.Width <= 256 && format != "JPEG image";   // JPEG exempt: square JPEGs are avatars/thumbcache
        if (iconCandidate && v.Alpha) return "icon (transparent square)";
        if (iconCandidate && IconSizes.Contains(v.Width)) return "icon (Windows icon size)";
        return v.Alpha && AppTileSizes.Contains((v.Width, v.Height)) ? "app tile/logo (Windows Store asset size)" : null;
    }

    /// <summary>Camera make/model and capture time from the EXIF block alone (ImageSharp Identify — no pixel decode).</summary>
    private static (string? Camera, string? Taken)? ExifSummary(Stream source, SignatureCarver.CarveHit hit, BodyBuffer? held = null)
    {
        try
        {
            byte[] buf; int n;
            if (held is { Held: true })
            {
                // A JPEG is never reassembled, so its held body starts at hit.Offset exactly like the contiguous re-read did.
                buf = held.Data; n = (int)Math.Min(held.Length, 1 << 20);
            }
            else
            {
                buf = new byte[(int)Math.Min(hit.Length, 1 << 20)];
                source.Seek(hit.Offset, SeekOrigin.Begin);
                n = 0; int r;
                while (n < buf.Length && (r = source.Read(buf, n, buf.Length - n)) > 0) n += r;
            }
            using var ms = new MemoryStream(buf, 0, n, writable: false);
            var exif = SixLabors.ImageSharp.Image.Identify(ms).Metadata.ExifProfile;
            if (exif is null) return null;
            string? Text(SixLabors.ImageSharp.Metadata.Profiles.Exif.ExifTag<string> tag) =>
                exif.GetValue(tag)?.Value is { } v && !string.IsNullOrWhiteSpace(v) ? v.Trim('\0', ' ') : null;
            var make = Text(SixLabors.ImageSharp.Metadata.Profiles.Exif.ExifTag.Make);
            var model = Text(SixLabors.ImageSharp.Metadata.Profiles.Exif.ExifTag.Model);
            var camera = make is null ? model : model is not null && model.StartsWith(make, StringComparison.OrdinalIgnoreCase) ? model : $"{make} {model}".Trim();
            var when = Text(SixLabors.ImageSharp.Metadata.Profiles.Exif.ExifTag.DateTimeOriginal);
            if (when is not null && DateTime.TryParseExact(when, "yyyy:MM:dd HH:mm:ss", null, System.Globalization.DateTimeStyles.None, out var dt))
                when = dt.ToString("yyyy-MM-dd HH:mm:ss") + " (camera clock, no timezone)";
            return camera is null && when is null ? null : (camera, when);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;   // ImageSharp on untrusted bytes: any parse failure just means no EXIF
        }
    }

    /// <summary>Classify --target WITHOUT opening it: canonicalise first ("//dev/sda", "/./dev/sda", a relative "dev/sda" and a symlink to a device all name the device),
    /// then a device node is a raw surface whatever its spelling. Only a regular file is an image; everything else is guarded.</summary>
    internal static async Task<(string? Path, bool Raw)> ResolveSurfaceAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var target = context.TargetPath;
        if (!OperatingSystem.IsWindows())
        {
            try { target = CarveGuard.CanonicalPath(target); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { /* keep the spelling we were given */ }
        }
        if (IsRawDevicePath(target) || IsBlockDeviceNode(target)) return (target, true);
        if (File.Exists(target)) return (target, false);
        var device = await ResolveDeviceAsync(moduleId, context, ct);
        return (device, device is not null);
    }

    /// <summary>Validator read budget for a swept length; an unknown (<= 0) length still gets the floor, never unbounded.</summary>
    internal static long ValidatorBudget(long basis) => Math.Max(ValidatorBudgetFloorBytes, ValidatorBudgetMultiplier * Math.Max(0, basis));

    /// <summary>True when carved/ exists as a link / reparse point or as a non-directory; an unreadable entry counts as a link (fail closed).</summary>
    internal static bool CarvedDirIsLinkOrFile(string carvedDir)
    {
        try
        {
            var di = new DirectoryInfo(carvedDir);
            if (di.LinkTarget is not null || (di.Exists && di.Attributes.HasFlag(FileAttributes.ReparsePoint))) return true;
            return !di.Exists && (File.Exists(carvedDir) || new FileInfo(carvedDir).LinkTarget is not null);   // dangling link or a plain file
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return true; }
    }

    // A device node outside /dev (mknod elsewhere) still answers the block-device ioctl; a regular image never does.
    private static bool IsBlockDeviceNode(string path)
    {
        if (OperatingSystem.IsWindows() || !File.Exists(path)) return false;
        try
        {
            // st_size is 0 for a device node, so a zero-length "file" or a failed ioctl is not provably an image: guard it (fail closed).
            if (new FileInfo(path).Length == 0) return true;
            using var fs = ReadOnlyOpen.Open(path);
            return DeviceLength.IsBlockDevice(fs.SafeFileHandle);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return true; }
    }

    /// <summary>Pre-flight for ScanRunner (B3): run BEFORE --output is created. Returns the refusal text when carving is selected, the surface is not a regular
    /// file and --output could sit on it; null to proceed. Fails closed exactly like the module-local guard, which stays as defence in depth.</summary>
    public static async Task<string?> PreflightAsync(CollectionContext context, CancellationToken ct)
    {
        if (!context.LabMode || !context.CarveUnallocatedOptIn) return null;
        var (path, raw) = await ResolveSurfaceAsync("crossplatform.carving", context, ct);
        if (path is null || !raw) return null;
        var guard = await CarveGuard.CheckAsync("crossplatform.carving", context, path, ct);
        return guard.Refuse
            ? $"Carving refused before anything was written: {guard.Reason}. --output must be on other media than the carve surface " +
              "(e.g. the ForenSight USB); writing to the evidence device would overwrite the free space being recovered."
            : null;
    }

    /// <summary>Open the target for streaming: a disk image/file opens directly, and a mount point (or any
    /// path on a mounted volume) resolves to the raw device that actually holds it. That resolve is carve-1 —
    /// every recorded sweep passed '/' or 'C:\', which this module used to reject before reading a byte, so
    /// unallocated carving had never once run. Returns (stream, surfaceLength or -1 when the device won't
    /// report one, usedRawElevatedRead, the path actually opened — null when nothing resolved at all, which
    /// is a different disclosure from "resolved but could not be opened").</summary>
    private static async Task<(Stream? Stream, long Length, bool ElevatedRaw, string? Opened, string LengthSource)> OpenTargetAsync(
        string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (path, raw) = await ResolveSurfaceAsync(moduleId, context, ct);

        if (path is null)
            return (null, 0, false, null, "not reported by the device");
        try
        {
            // N7 (security audit 2026-09-29): the same read-only, no-atime-mutation-WHERE-POSSIBLE open
            // every other target-file read in this codebase uses — an image-file target used to get a
            // plain FileStream here, the one place that still could have touched atime.
            var file = ReadOnlyOpen.Open(path, out var fellBackToAtimeUpdatingOpen);
            if (!raw)
            {
                // N7 follow-up (BLOCKING, re-audit 2026-09-29): routing through ReadOnlyOpen is not
                // itself a guarantee — Linux protects atime only via O_NOATIME, and only when the
                // process owns the file or has CAP_FOWNER; macOS/Windows have no O_NOATIME equivalent
                // at all. Disclose the actual per-OS outcome of THIS open rather than let the N7 fix
                // imply a promise it cannot keep on two of the three shipped OSes. Precedent:
                // ContentExtractionModule.cs:121-131/272-278, FileCategoryEngine.cs:569-596.
                string atimeNote = OperatingSystem.IsLinux()
                    ? (fellBackToAtimeUpdatingOpen
                        ? "O_NOATIME refused (EPERM) — atime may update"
                        : "opened O_NOATIME")
                    : "no O_NOATIME equivalent — the image file's atime may update; use a write-blocked/read-only mount";
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"The disk image was opened read-only for carving. Image file '{path}' opened read-only for streaming — {atimeNote}. mtime/ctime " +
                    "are never mutated (this module never writes to the target).");
                long len = DeviceLength.Probe(file, out var src);
                return (file, len, false, path, src);
            }

            // A raw device refuses every unaligned read (EINVAL / ERROR_INVALID_PARAMETER), and the scan
            // resumes at natural offsets — so the device is addressed through the aligning layer or not
            // at all. A null wrap means the device would not serve even an aligned read at offset 0.
            var aligned = AlignedDeviceStream.TryWrap(file);
            if (aligned is null)
            {
                file.Dispose();
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"The disk could not be read for carving. '{path}' opened but would not serve a block-aligned read at offset 0 at any block " +
                    "size from 512 to 4,096 bytes — the device is not readable. This is a failure to read the " +
                    "surface, not a finding that the surface holds nothing.");
                return (null, 0, true, path, "not reported by the device");
            }
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Disk reads were adjusted to the disk's block size. Reads to '{path}' are widened to its {aligned.BlockSize:N0}-byte device block size " +
                "(read from the device, not assumed). A raw device rejects any read whose offset or length is not a block " +
                "multiple, and the scan resumes at natural offsets — unwidened, the first such read aborts the " +
                "whole carve mid-scan.");
            long alignedLen = DeviceLength.Probe(aligned, out var alignedSrc);
            return (aligned, alignedLen, true, path, alignedSrc);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, 0, raw, path, "not reported by the device");
        }
    }

    /// <summary>The carved/ name was already taken (a stale file, a directory or a planted link); nothing was written or removed.</summary>
    private sealed class OutputNameTakenException : IOException
    {
        public OutputNameTakenException(string path) : base($"output name already existed: {path}") { }
    }
    // Never prints 100.0% unless every block is zero; wording depends on whether anything was kept.
    internal static string ZeroFootprint(long zero, long total, int kept)
    {
        double pct = total > 0 ? 100.0 * zero / total : 0;
        string shown = zero == total ? "100.0%" : pct >= 99.95 ? ">99.9%" : $"{pct:F1}%";
        string tail = kept == 0
            ? "The absence of recovered pictures here is expected, not a scan failure."
            : $"Most of the free space is zeroed; the {kept:N0} recovered object(s) came from the non-zero remainder.";
        return $"Carving: {shown} of the free space reads as zeros. On an SSD this matches TRIM (deleted blocks are erased and read back " +
               "as zeros) or with a wiped volume. Deleted files whose blocks were zeroed cannot be recovered by any carving tool. " + tail;
    }


    private static string DropLabel(FormatStructure.DropReason r) => r switch
    {
        FormatStructure.DropReason.NotThisFormat => "not this format",
        FormatStructure.DropReason.Truncated => "truncated",
        FormatStructure.DropReason.Corrupt => "corrupt",
        FormatStructure.DropReason.BombCap => "decompression-bomb cap",
        FormatStructure.DropReason.Unsupported => "unsupported variant",
        _ => "other",
    };

    // internal: the carve-1 tripwire test asserts a real host's own volume root resolves to a device.
    internal static bool IsRawDevicePath(string p) =>
        p.StartsWith("/dev/", StringComparison.Ordinal) || p.StartsWith(@"\\.\", StringComparison.Ordinal)
        || p.StartsWith(@"\\?\", StringComparison.Ordinal);

    // internal: lets a test pin the A15 volume-vs-container distinction without a real device. Reuses
    // MacDeletedCollector's own container-ref validation rather than a second pattern for the same shape:
    // strip "/dev/" and the raw-device "r" prefix, and whatever is left is a container ("diskN") only if
    // MacDeletedCollector.IsValidContainerRef says so — a volume/partition node ("diskNsM") never does.
    // Requires the "disk" prefix too (N2, code review 2026-09-29): without it, anything that isn't a
    // container ref — "/dev/null", "/dev/fd/3", a typo'd path — reads as a "volume node" and gets the A15
    // elevation message it has no business getting.
    internal static bool IsMacVolumeNode(string devicePath)
    {
        var name = devicePath.StartsWith("/dev/", StringComparison.Ordinal) ? devicePath["/dev/".Length..] : devicePath;
        if (name.StartsWith('r')) name = name[1..];
        return name.StartsWith("disk", StringComparison.Ordinal) && !MacDeletedCollector.IsValidContainerRef(name);
    }

    /// <summary>A mount point / path on a mounted volume → the raw device holding it, reusing the per-OS
    /// resolvers the deleted-file tiers already ship rather than parsing a device name off the path. On
    /// Windows that is the volume GUID device, not the drive letter: a volume mounted as a DIRECTORY spells
    /// 'C:\...' but is a different disk (#15-10). Null when nothing resolves.</summary>
    internal static async Task<string?> ResolveDeviceAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (!Directory.Exists(context.TargetPath))
            return null;

        string? device = null;
        if (context.HostOs == HostOs.Linux)
            device = LinuxDeletedCollector.ResolveBlockDevice(context.TargetPath, out _);
        else if (context.HostOs == HostOs.Windows)
            device = RawVolume.DevicePath(context.TargetPath);
        else if (context.HostOs == HostOs.MacOS && await MacDeletedCollector.ResolveTargetAsync(moduleId, context, ct) is { } r)
            device = MacDeletedCollector.ToCharacterDevice(r.RawDevice);  // buffered /dev/diskN is EBUSY while mounted

        if (device is not null)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The whole disk was used as the carving surface, not just the folder given. --target '{context.TargetPath}' is a mount point or a path on a mounted volume, not an " +
                $"image file — resolved to raw device '{device}', asked of the OS rather than parsed off the path. " +
                "The whole device is the carve surface: carving is signature-based and has no notion of a subtree, " +
                "so pointing at a folder carves its entire volume, not that folder.");
        return device;
    }

    /// <summary>Copy a carved object out chunk-by-chunk, hashing as it goes — a 500 MB body never lands in RAM.
    /// Returns the hashes and the byte count actually recovered (short when the surface ended early).</summary>
    private static async Task<(string Sha, string Md5, long Written)> ExtractAsync(
        Stream source, IReadOnlyList<(long Offset, long Length)> fragments, string? outPath, CancellationToken ct, BodyBuffer? keep = null)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        var buf = new byte[CopyChunkBytes];
        long written = 0;
        // Hash-only pass for a small body: read straight into the reusable held buffer so later phases need no second read of the surface.
        long planned = 0;
        foreach (var f in fragments) planned += Math.Max(0, f.Length);
        var hold = keep is not null && outPath is null && planned > 0 && planned <= MaxHeldBodyBytes;
        if (keep is not null) { keep.Held = false; keep.Length = 0; }
        if (hold && keep!.Data.Length < planned) keep.Data = new byte[planned];

        // outPath null = hash-only pass: nothing is written until the object is known to be kept.
        FileStream? created = null;
        if (outPath is not null)
        {
            // CreateNew = O_EXCL: it neither follows a planted symlink nor truncates a stale file; an existing name is reported, never overwritten.
            try { created = new FileStream(outPath, FileMode.CreateNew, FileAccess.Write, FileShare.None); }
            catch (IOException) when (File.Exists(outPath) || Directory.Exists(outPath) || new FileInfo(outPath).LinkTarget is not null) { throw new OutputNameTakenException(outPath); }
            catch (UnauthorizedAccessException) when (Directory.Exists(outPath)) { throw new OutputNameTakenException(outPath); }
        }
        await using (var outFs = created)
        {
            foreach (var (offset, length) in fragments)
            {
                long done = 0;
                source.Seek(offset, SeekOrigin.Begin);
                while (done < length)
                {
                    ct.ThrowIfCancellationRequested();
                    int want = (int)Math.Min(buf.Length, length - done);
                    int n = hold
                        ? await source.ReadAsync(keep!.Data.AsMemory((int)written, want), ct)
                        : await source.ReadAsync(buf.AsMemory(0, want), ct);
                    if (n == 0) break;
                    var (chunkArr, chunkAt) = hold ? (keep!.Data, (int)written) : (buf, 0);
                    sha.AppendData(chunkArr, chunkAt, n);
                    md5.AppendData(chunkArr, chunkAt, n);
                    if (outFs is not null) await outFs.WriteAsync(buf.AsMemory(0, n), ct);
                    done += n;
                    written += n;
                }
            }
        }
        if (hold) { keep!.Held = true; keep.Length = (int)written; }
        return (Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(),
                Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant(),
                written);
    }

    /// <summary>A reusable in-memory copy of the body just hashed (the loop is sequential, so one buffer serves every hit).</summary>
    internal sealed class BodyBuffer
    {
        public byte[] Data = Array.Empty<byte>();
        public int Length;
        public bool Held;
    }

    /// <summary>Writes the held body with the same CreateNew (O_EXCL) discipline as the streaming path; its hashes are the hash pass's, since they cover these exact bytes.</summary>
    private static async Task<(string Sha, string Md5, long Written)> WriteHeldAsync(BodyBuffer body, string sha, string md5, string outPath, CancellationToken ct)
    {
        FileStream created;
        try { created = new FileStream(outPath, FileMode.CreateNew, FileAccess.Write, FileShare.None); }
        catch (IOException) when (File.Exists(outPath) || Directory.Exists(outPath) || new FileInfo(outPath).LinkTarget is not null) { throw new OutputNameTakenException(outPath); }
        catch (UnauthorizedAccessException) when (Directory.Exists(outPath)) { throw new OutputNameTakenException(outPath); }
        await using (created)
            await created.WriteAsync(body.Data.AsMemory(0, body.Length), ct);
        return (sha, md5, body.Length);
    }
}
