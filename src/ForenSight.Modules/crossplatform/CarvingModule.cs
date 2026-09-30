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
/// round 2 and have since SHIPPED (<see cref="SignatureCarver.ReassemblyOptions"/>). Free space is the DEFAULT
/// scope (--carve-unallocated), failing open to the full surface when the allocation map is unreadable;
/// --carve-whole-disk widens it to allocated space too. Still deferred: carving
/// a fragmented object whose fragments are out of order, which no signature-only engine can resolve.
/// </summary>
public sealed class CarvingModule : ICollectorModule
{
    private const string Sub = "Carved File";
    private const int MaxFiles = 50_000;
    private const long MaxTotalBytes = 5L * 1024 * 1024 * 1024;  // 5 GB carved-output ceiling
    private const int CopyChunkBytes = 1024 * 1024;              // extraction granularity — bodies never materialize whole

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
                "Carving: skipped — Lab Mode is off. Unallocated carving is slow, false-positive-heavy, and " +
                "filename-free; it is a Lab-tier deep-recovery pass (--lab), never the default triage path.");
            return Array.Empty<Fact>();
        }
        // Opt-in — even in Lab Mode, carving only runs when explicitly requested.
        if (!context.CarveUnallocatedOptIn)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Carving: available but NOT run — neither --carve-unallocated (free space) nor --carve-whole-disk " +
                "was set. Opt-in only (slow, heavy).");
            return Array.Empty<Fact>();
        }

        var (stream, length, elevatedRaw, opened, lengthSource) = await OpenTargetAsync(Id, context, cancellationToken);
        if (stream is null)
        {
            // A15 (docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4.1): a MOUNTED APFS volume node (/dev/rdiskNsM)
            // refuses a raw open with EPERM EVEN AS ROOT — verified on real hardware, but only while
            // ALREADY elevated. When we are not, we genuinely don't know yet whether elevation alone would
            // have fixed it, so "re-run elevated" stays the primary advice; the container-device note is
            // added rather than substituted.
            bool isMacVolumeNode = opened is not null && context.HostOs == HostOs.MacOS && IsMacVolumeNode(opened);
            var openFailure = isMacVolumeNode && Environment.IsPrivilegedProcess
                ? $" — it resolved to raw device '{opened}', but opening that device failed. On macOS a MOUNTED " +
                  "APFS VOLUME node refuses raw reads EVEN AS ROOT (verified on real hardware) — this is not a " +
                  "privilege problem, and re-running elevated will not fix it. Point --target at the CONTAINER " +
                  "device instead (e.g. /dev/rdiskN, without the partition suffix). Skipped."
                : isMacVolumeNode
                    ? $" — it resolved to raw device '{opened}', but opening that device failed. A raw device " +
                      "read needs an elevated process; re-run elevated. Note: on a mounted APFS volume node this " +
                      "fails even elevated — point --target at the CONTAINER device instead (e.g. /dev/rdiskN, " +
                      "without the partition suffix). Skipped."
                    : opened is null
                        ? " — it is neither a disk image/file, a raw device, nor a path whose holding volume could be " +
                          "resolved to a device. Point --target at a disk image, a block device, or a mounted volume. Skipped."
                        : $" — it resolved to raw device '{opened}', but opening that device failed. A raw device read " +
                          "needs an elevated process; re-run elevated. Skipped.";
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Carving: target '{context.TargetPath}' could not be opened as a carve surface" + openFailure);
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

        context.Footprint.Record(elevatedRaw ? FootprintKind.Elevation : FootprintKind.Other, Id,
            // N4 (security audit 2026-09-29): the surface length's SOURCE — Stream.Length, Seek(End), or
            // an OS ioctl — is disclosed alongside the number itself, since a raw ioctl answer carries a
            // different trust level than the filesystem simply reporting a file's own size.
            $"Carving: streaming {(length > 0 ? $"{length:N0} bytes (length via {lengthSource})" : $"the full surface (size {lengthSource})")} " +
            $"of '{opened}'{(opened == context.TargetPath ? "" : $" (resolved from --target '{context.TargetPath}')")}" +
            (elevatedRaw ? "; raw device read (elevated) — read-only, no atime mutation" : "") +
            ". Sliding-window scan with header-length overlap and targeted forward footer search, so objects " +
            "spanning window boundaries are carved whole. " +
            (scanExtents is not null
                ? $"SCOPE: free space ONLY (--carve-unallocated) — allocation map read as {freeSpace!.Reason}, " +
                  $"{scanExtents.Count:N0} free extent(s) totalling {freeSpace.TotalBytes:N0} bytes " +
                  $"({(length > 0 ? 100.0 * freeSpace.TotalBytes / length : 0):F1}% of the surface). Allocated " +
                  "clusters, file slack and volume slack were NOT scanned; an object spanning two free extents " +
                  "recovers only its first fragment. Use --carve-whole-disk to scan allocated space too."
                : !context.CarveWholeDisk
                    ? $"SCOPE: FULL surface — --carve-unallocated asks for free space only, but the allocation map " +
                      $"could NOT be read ({freeSpace!.Reason}), so the carve fell back to scanning the whole disk " +
                      "rather than guessing at a subset. Nothing was skipped; allocated files will be re-found too."
                    : "SCOPE: full surface (--carve-whole-disk) — allocated clusters, file slack and volume slack " +
                      "were scanned as well as free space.") +
            $" The volume's allocation map was read either way, for its cluster size ({(freeSpace.ClusterBytes > 0 ? $"{freeSpace.ClusterBytes:N0} bytes" : "unavailable — a 4,096-byte default is assumed")}), " +
            "which is the step size fragment reassembly searches on. Carved bodies + SHA-256/MD5 written " +
            "ONLY to --output/carved/, never the target.");

        var carvedDir = Path.Combine(context.OutputDirectory, "carved");
        Directory.CreateDirectory(carvedDir);

        var facts = new List<Fact>();
        long carvedBytes = 0;
        long budgetedBytes = 0;   // what the carver bills its own MaxTotalBytes budget — see below
        // Cluster size comes from the allocation map when we have one — fragment boundaries only ever
        // fall on an allocation unit, so a wrong guess just costs candidates, never correctness.
        var reassembly = freeSpace.ClusterBytes > 0
            ? SignatureCarver.ReassemblyOptions.Default with { ClusterSize = freeSpace.ClusterBytes }
            : SignatureCarver.ReassemblyOptions.Default;

        // Surface position, reported as the scan sweeps rather than only when it finds something. A
        // carve that goes ten minutes without a hit used to leave the status line on a stale offset,
        // which is the same thing a stuck scan looks like.
        var carvedSoFar = 0;
        // W-CARVE-BUDGET: the furthest offset the sweep actually reached, kept so the footprint can state
        // real coverage instead of inferring it from counts that are false exactly when it matters.
        long scannedTo = 0;
        void OnScanned(long offset)
        {
            scannedTo = Math.Max(scannedTo, offset);
            SetScanActivity(offset);
        }
        void SetScanActivity(long offset) => context.Progress.SetActivity(
            length > 0
                ? $"scanning 0x{offset:x} — {100.0 * offset / length:F1}% of the surface, {carvedSoFar:N0} object(s) carved"
                : $"scanning 0x{offset:x} — {carvedSoFar:N0} object(s) carved");

        var hits = scanExtents is not null
            ? SignatureCarver.Carve(stream, scanExtents, SignatureCarver.DefaultSignatures(), MaxFiles, MaxTotalBytes,
                                    reassembly: reassembly, onScanned: OnScanned, ct: cancellationToken)
            : SignatureCarver.Carve(stream, length, SignatureCarver.DefaultSignatures(), MaxFiles, MaxTotalBytes,
                                    reassembly: reassembly, onScanned: OnScanned, ct: cancellationToken);

        int reassembled = 0;
        // L5-R2 (measured 2026-09-13: 65 of 1,354 carves, 3.66 GB): a format with no structural
        // validator whose determined length lands EXACTLY on that format's size cap is the carver
        // saying "found a header, never found a footer, gave up at the wall" — not a recovered file.
        // Dropped BEFORE any byte is written, so the output folder never grows for it (L-FINDING-2:
        // a prior run filled a VM's 1.7 GB /tmp and lost its footprint log doing exactly this write).
        long uncappedDropped = 0, uncappedDroppedBytes = 0;
        var uncappedDroppedByFormat = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var hit in hits)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (IsUnvalidatedAtCap(hit))
            {
                uncappedDropped++;
                uncappedDroppedBytes += hit.Length;
                uncappedDroppedByFormat[hit.Signature.Name] = uncappedDroppedByFormat.GetValueOrDefault(hit.Signature.Name) + 1;
                continue; // not written, not hashed, not reported — see the footprint disclosure below
            }

            var fileName = $"{hit.Offset:x}_{hit.Signature.Name.Replace(' ', '_').Replace('/', '-')}" +
                           (hit.IsReassembled ? "_reassembled" : "") + $".{hit.Signature.Extension}";
            var outPath = Path.Combine(carvedDir, fileName);
            var fragments = hit.Fragments ?? new[] { (hit.Offset, (long)hit.Length) };
            var (sha, md5, written) = await ExtractAsync(stream, fragments, outPath, cancellationToken);
            carvedBytes += written;
            // What the CARVER charges its own budget is the hit's length, not the bytes we manage to
            // write — they differ when extraction is short. Track the carver's quantity too, or the
            // cap disclosure below silently fails to fire on the run that actually hit the cap:
            // measured on the real host, a 3.16% sweep ended on the carver's 5 GiB budget while
            // `carvedBytes` was still under it, so `cappedOut` was false.
            budgetedBytes += hit.Length;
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

        var uncappedBreakdown = string.Join("; ", uncappedDroppedByFormat.OrderByDescending(e => e.Value).Select(e => $"{e.Key}={e.Value}"));
        context.Footprint.Record(FootprintKind.Other, Id,
            $"{Sub}: {uncappedDropped:N0} unvalidated carve(s) totalling {uncappedDroppedBytes:N0} byte(s) were " +
            "DROPPED before a single byte was written to '--output/carved/' and are NOT in facts.json. Test: the " +
            "format carries no structural validator (validated=false) AND the carve's determined length is " +
            "EXACTLY that format's size cap — a header was found, no footer ever was, and the carve ran to the " +
            "wall rather than recovering a real, bounded object. An unvalidated carve that stops SHORT of its " +
            "cap is KEPT (a truncated real file is still evidence); only one that hit the cap exactly is dropped." +
            (uncappedDropped > 0 ? $" Breakdown: {uncappedBreakdown}." : ""));

        // W-CARVE-BUDGET (measured on W11, 2026-09-21): this used to be the ONLY early-stop signal, and it
        // is computed from POST-DROP numbers — so when 85 discarded candidates spent the byte budget and
        // ended the carve at 0.06% of a 256 GB volume, `facts.Count` was 281 against a 50,000 cap and
        // `carvedBytes` 100 MB against 5 GiB. Both false; nothing was disclosed. Coverage is now stated
        // unconditionally, from the offset the sweep actually reached, and the warning keys on THAT.
        bool cappedOut = facts.Count >= MaxFiles || budgetedBytes >= MaxTotalBytes;
        // One window of slack: OnScanned fires at each window START, so a completed scan's last report is
        // up to a window short of the end.
        bool sweptToEnd = length <= 0 || scannedTo >= length - SignatureCarver.DefaultWindowBytes;
        var coverage = length > 0
            ? $"{100.0 * Math.Min(scannedTo, length) / length:F2}% of the surface ({scannedTo:N0} of {length:N0} byte(s))"
            : $"{scannedTo:N0} byte(s) (the device reported no length, so coverage is unknowable)";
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
            $" SURFACE SWEPT: {coverage}." +
            (cappedOut ? $" RUN STOPPED AT A CAP ({MaxFiles:N0} objects / {MaxTotalBytes:N0} bytes)." : "") +
            (!sweptToEnd
                ? " THE SCAN DID NOT REACH THE END OF THE SURFACE — everything past the swept offset above " +
                  "was NOT looked at, and absence of a result beyond it means NOTHING. Re-run against the " +
                  "unscanned remainder, or narrow the surface, before treating this carve as complete."
                : ""));

        // N5 (security audit 2026-09-29): a raw device's block-aligning layer silently retries and
        // sometimes gives up — disclose both, and the cause, rather than let a mid-disk I/O error look
        // identical to a clean scan that simply reached the end of a shorter device.
        if (stream is AlignedDeviceStream ads && (ads.RecoveredChunkCount > 0 || ads.AbandonedChunkCount > 0))
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Carving: the raw-device read layer recovered {ads.RecoveredChunkCount:N0} chunk read(s) by " +
                "halving an in-bounds-but-refused request, and abandoned " +
                $"{ads.AbandonedChunkCount:N0} chunk read(s) entirely (refused even a single {ads.BlockSize:N0}-byte " +
                "block)." +
                (ads.AbandonedChunkCount > 0
                    ? $" An abandoned chunk ends the surface EARLY at that offset, mid-disk — not necessarily at " +
                      $"the device's true end — and is exactly the failure mode SURFACE SWEPT above would " +
                      $"otherwise look identical to a clean scan for. Last I/O failure: \"{ads.LastReadFailureReason}\"."
                    : ""));
        return facts;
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
        var target = context.TargetPath;
        string? path;
        bool raw;
        if (IsRawDevicePath(target)) { path = target; raw = true; }
        else if (File.Exists(target)) { path = target; raw = false; }
        else { path = await ResolveDeviceAsync(moduleId, context, ct); raw = path is not null; }

        if (path is null)
            return (null, 0, false, null, "not reported by the device");
        try
        {
            // N7 (security audit 2026-09-29): the same read-only, no-atime-mutation-WHERE-POSSIBLE open
            // every other target-file read in this codebase uses — an image-file target used to get a
            // plain FileStream here, the one place that still could have touched atime.
            var fallbacksBefore = ReadOnlyOpen.NoAtimeFallbackCount;
            var file = ReadOnlyOpen.Open(path);
            if (!raw)
            {
                // N7 follow-up (BLOCKING, re-audit 2026-09-29): routing through ReadOnlyOpen is not
                // itself a guarantee — Linux protects atime only via O_NOATIME, and only when the
                // process owns the file or has CAP_FOWNER; macOS/Windows have no O_NOATIME equivalent
                // at all. Disclose the actual per-OS outcome of THIS open rather than let the N7 fix
                // imply a promise it cannot keep on two of the three shipped OSes. Precedent:
                // ContentExtractionModule.cs:121-131/272-278, FileCategoryEngine.cs:569-596.
                bool fellBackToAtimeUpdatingOpen = ReadOnlyOpen.NoAtimeFallbackCount != fallbacksBefore;
                string atimeNote = OperatingSystem.IsLinux()
                    ? (fellBackToAtimeUpdatingOpen
                        ? "O_NOATIME refused (EPERM) — atime may update"
                        : "opened O_NOATIME")
                    : "no O_NOATIME equivalent — the image file's atime may update; use a write-blocked/read-only mount";
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Carving: image file '{path}' opened read-only for streaming — {atimeNote}. mtime/ctime " +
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
                    $"Carving: '{path}' opened but would not serve a block-aligned read at offset 0 at any block " +
                    "size from 512 to 4,096 bytes — the device is not readable. This is a FAILURE to read the " +
                    "surface, NOT a finding that the surface holds nothing.");
                return (null, 0, true, path, "not reported by the device");
            }
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Carving: reads to '{path}' are widened to its {aligned.BlockSize:N0}-byte device block size " +
                "(probed, not assumed). A raw device rejects any read whose offset or length is not a block " +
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

    /// <summary>L5-R2: the exact "header found, footer never found, ran to the wall" test — a format
    /// with no structural validator whose determined length lands exactly on that format's size cap.
    /// Pure and unit-tested; production calls this same function, so a test against it fails if the
    /// real drop rule ever regresses. Deliberately NOT true for a validated format run to its cap (a
    /// validator/footer confirmed the length independently) nor for an unvalidated carve that stopped
    /// SHORT of the cap (a truncated real file, still evidence).</summary>
    internal static bool IsUnvalidatedAtCap(SignatureCarver.CarveHit hit) => hit.IsUnvalidatedAtCap;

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
                $"Carving: --target '{context.TargetPath}' is a mount point or a path on a mounted volume, not an " +
                $"image file — resolved to raw device '{device}', asked of the OS rather than parsed off the path. " +
                "The WHOLE device is the carve surface: carving is signature-based and has no notion of a subtree, " +
                "so pointing at a folder carves its entire volume, not that folder.");
        return device;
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
