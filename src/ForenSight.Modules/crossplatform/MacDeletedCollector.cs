using System.Buffers.Binary;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// macOS APFS deleted-file recovery (docs/decisions/deleted-file-recovery.md §6, plus the FileVault
/// amendment in docs/decisions/deleted-file-recovery-filevault-amendment.md). Raw tier: reads the raw
/// device, walks container → container-omap → volume superblock → FS-tree, diffs snapshot-vs-live.
/// FileVault-encrypted volumes read as ciphertext here — disclosed, not faked. Opt-in mount tier
/// (amendment §10, Option C): only when the raw tier finds nothing, mounts a local Time Machine
/// snapshot read-only through the OS's own unlocked FileVault key and diffs that instead.
///
/// RUNTIME-GATED (macOS only) + ELEVATION-GATED (root). Pure parsers are unit-tested against synthetic
/// bytes; device/CLI traversal is macOS-only and best-effort.
/// </summary>
internal static class MacDeletedCollector
{
    private const string SubVolume = "APFS Recovery Volume";
    private const uint NxsbMagic = 0x4253584E; // 'NXSB'
    private const uint ApsbMagic = 0x42535041; // 'APSB'
    private const int BtnodeRoot = 0x1;
    private const int BtnodeLeaf = 0x2;
    // j-record types (key high 4 bits) and the fixed root-directory inode.
    private const int JTypeSnapMetadata = 1;
    private const int JTypeInode = 3;
    private const int JTypeFileExtent = 8;
    private const int JTypeDirRec = 9;
    private const long ApfsRootDirInode = 2;

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "APFS deleted-file recovery was skipped: this is not a Mac. Empty result set, no error.");
            return Array.Empty<Fact>();
        }
        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "APFS deleted-file recovery was skipped: it needs root access. Raw device access needs root and this process is " +
                "unprivileged. Re-run elevated to read the APFS container. Only the trash tier ran.");
            return Array.Empty<Fact>();
        }

        var resolved = await ResolveTargetAsync(moduleId, context, ct);
        if (resolved is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS recovery found no disk for the target. Could not resolve a device for target '{context.TargetPath}'. Point --target at " +
                "the APFS container device (e.g. /dev/disk1), a raw image, or a mounted volume/mountpoint " +
                "(resolved via 'diskutil info'). Skipped.");
            return Array.Empty<Fact>();
        }
        var device = resolved.Value.RawDevice;
        // §10.13: open the CHARACTER device (/dev/rdiskN), not the buffered BLOCK device
        // (/dev/diskN) resolved.RawDevice otherwise names. This is a transform at the open call
        // site only — resolved.RawDevice itself (used below by RunMountTierAsync's
        // ContainerRefFromDevicePath F7 comparison, and in every disclosure string) stays in its
        // original "/dev/diskN" form throughout. On macOS/BSD, the block device is exclusively
        // held by the kernel while any volume on it is mounted — opening it is the textbook EBUSY
        // ("Resource busy") cause; the character-device sibling is the raw/unbuffered interface
        // meant for exactly this read and does not hit EBUSY merely because the volume is mounted.
        var openDevice = ToCharacterDevice(device);

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"APFS recovery is reading the disk directly, read-only. Opening raw device '{openDevice}' (read-only, the character/unbuffered device — " +
            "avoids the buffered block device's EBUSY-while-mounted failure). Raw reads bypass the FS layer — " +
            "no atime/mtime/ctime mutation. No write is ever issued.");
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "APFS recovery returns nothing on a FileVault-encrypted volume. If this volume is FileVault-encrypted, its metadata " +
            "is unreadable without the key — recovery returns nothing rather than pretending. APFS deleted-file " +
            "recovery is snapshot-based; this round surfaces the volume's snapshots (recoverable prior states).");

        var facts = new List<Fact>();
        try
        {
            using var dev = new FileStream(openDevice, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            SurfaceRecoveryState(moduleId, dev, context, facts);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // §10.13 CORRECTED disclosure: the open now uses the character device, so a failure
            // here is no longer the block-device EBUSY case (that misattribution named FileVault
            // for an error that had nothing to do with encryption). An open failure at this point
            // is a genuine access/device problem; unreadable-but-successfully-opened FileVault
            // ciphertext surfaces downstream instead, in SurfaceRecoveryState's own parse-failure path.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS recovery could not read the disk. Raw device read failed ({ex.GetType().Name}: {ex.Message}) — the device could " +
                "not be opened for a raw read. This is not the FileVault case (a successful open of encrypted " +
                "metadata reads as ciphertext, it does not fail to open). Other tiers unaffected.");
        }

        facts.AddRange(await RunMountTierAsync(moduleId, context, resolved.Value, facts, ct));

        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    // ---- Gateway #11 amendment: opt-in mount-and-diff tier (raw tier always runs first) ----------

    // internal (not private): the LOCKED gating/ordering rules (§10 Q3/Q6) are the test-engineering
    // surface for Gateway #11's amendment tests — direct calls let those be pinned without needing
    // root/a real macOS host, which the mount CLI children genuinely require.
    internal static async Task<List<Fact>> RunMountTierAsync(
        string moduleId, CollectionContext context, ResolvedTarget resolved, List<Fact> rawFacts, CancellationToken ct)
    {
        var facts = new List<Fact>();
        if (!context.RecoverFileVaultSnapshotsOptIn)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Snapshot recovery was not run because --recover-filevault-snapshots was not set. APFS FileVault snapshot mount-and-diff: not run.");
            return facts;
        }

        // QuickLook thumbnail-cache feature spec (docs/decisions/deleted-file-recovery-quicklook-
        // thumbnails.md §15.4 point 2): the snapshot-vs-live DIFF below is redundant once the raw
        // tier already found deletions (LOCKED ordering, unchanged — diff still never runs twice for
        // the same reason). But the QuickLook cache reaches back in time BEFORE the snapshot itself,
        // a time window the raw tier's success does not cover and cannot make redundant. So the
        // mount now still runs when the raw tier succeeded — ONE snapshot, QuickLook only, never a
        // second diff pass. This WIDENS when this tier mounts (previously: zero mounts once the raw
        // tier succeeded; now: exactly one) — disclosed here, not silently changed.
        var rawRecovered = rawFacts.Count(f => f.SubArtifact == "APFS Snapshot (Deleted)");
        var skipDiff = rawRecovered > 0;
        if (skipDiff)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Snapshot comparison was skipped because the direct disk read already recovered files. APFS FileVault snapshot mount-and-diff: snapshot comparison skipped. The raw tier " +
                $"already recovered {rawRecovered} deleted file(s). One snapshot is still mounted for the QuickLook thumbnail-cache tier.");

        if (resolved.MountPoint is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Snapshot recovery was skipped: the target has no mounted location. APFS FileVault snapshot mount-and-diff: no live mount point is known for this target " +
                "(a raw device/image path, not a folder/mountpoint), so there is nothing to mount a snapshot of.");
            return facts;
        }

        // F7: the gateway's approval is premised on the mountpoint living OFF the target, under
        // --output, never a directory created on the target. Refuse rather than silently write to it.
        var targetContainer = ContainerRefFromDevicePath(resolved.RawDevice);
        var outputContainer = await ResolveContainerRefAsync(moduleId, context, context.OutputDirectory, ct);
        if (targetContainer is not null && outputContainer is not null &&
            string.Equals(targetContainer, outputContainer, StringComparison.OrdinalIgnoreCase))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Snapshot recovery was refused: the report folder is on the same disk as the target. APFS FileVault snapshot mount-and-diff: refused. --output ('{context.OutputDirectory}') is on the " +
                $"same APFS container ('{outputContainer}') as --target. Point --output at separate media and re-run.");
            return facts;
        }

        var locked = await IsVolumeLockedAsync(moduleId, context, resolved.VolumeName, ct);
        if (locked == true)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Snapshot recovery was skipped: the volume is locked by FileVault. APFS FileVault snapshot mount-and-diff: skipped — volume '{resolved.VolumeName ?? resolved.MountPoint}' " +
                "is FileVault locked. Cannot recover without the key.");
            return facts;
        }

        var snapshots = await ListLocalSnapshotsAsync(moduleId, context, resolved.MountPoint, ct);
        if (snapshots.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"No local Time Machine snapshots were found. APFS FileVault snapshot mount-and-diff: volume '{resolved.VolumeName ?? resolved.MountPoint}' is " +
                "unlocked but has no local Time Machine snapshots. No snapshot recovery is possible, including the QuickLook thumbnail-cache tier.");
            return facts;
        }

        // F12: disclose the probe ITSELF (a real read of TCC.db), not just a negative outcome — every
        // comparable read in this codebase discloses regardless of result.
        var fda = ProbeFullDiskAccess();
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Full Disk Access was checked before snapshot recovery. APFS FileVault snapshot mount-and-diff: checked Full Disk Access with a 16-byte read of " +
            $"'/Library/Application Support/com.apple.TCC/TCC.db' — result: " +
            $"{(fda == true ? "granted" : fda == false ? "denied" : "inconclusive")}.");
        // Settled on real hardware (§11 amendment): SIP does NOT block this mount, but Full Disk
        // Access DOES — without it the mount fails EPERM even as root with SIP on. Probe cheaply
        // (never blocks a mount that would work) so an absent-FDA run gets an actionable message
        // instead of a bare post-hoc mount failure.
        if (fda == false)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Snapshot recovery was skipped: Full Disk Access is not granted. APFS FileVault snapshot mount-and-diff: skipped — Full Disk Access is not granted to this " +
                "process. Snapshot mounting requires it (verified on real hardware: without it the mount " +
                "fails EPERM even as root with SIP on). This is a fixable operator condition, not a 'no " +
                "evidence found' result: grant Full Disk Access in System Settings > Privacy & Security > " +
                "Full Disk Access to this binary (or to the terminal running it, since a terminal-launched " +
                "process inherits the terminal's grant), then re-run.");
            return facts;
        }

        // F9: ONE deadline for the whole tier, not per-snapshot — macOS can keep ~24 hourly local
        // snapshots, and a per-snapshot budget could balloon to hours on an on-scene tool.
        var deadline = DateTime.UtcNow + SnapshotWalkBudget;
        // F10: newest-first + a cross-run dedup set — a file deleted once must not be reported once
        // per snapshot it happens to still be absent from.
        var reportedPaths = new HashSet<string>(StringComparer.Ordinal);
        var examinedSnapshots = 0;
        var anyTruncated = false;
        // QuickLook runs exactly ONCE per RunMountTierAsync call, on the first (newest) snapshot
        // actually mounted — the cache is a single cumulative history, not something that benefits
        // from being re-read once per snapshot the diff loop happens to visit.
        var quickLookPending = true;
        foreach (var snap in snapshots.OrderByDescending(s => s, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                anyTruncated = true;
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Snapshot recovery ran out of time. APFS FileVault snapshot mount-and-diff: total time budget ({SnapshotWalkBudget.TotalMinutes:0} " +
                    $"min, across all snapshots) exhausted before snapshot '{snap}' could be examined — remaining " +
                    "snapshots skipped; partial results from earlier ones kept.");
                break;
            }
            var runQuickLookHere = quickLookPending;
            var (snapFacts, truncated) = await MountOneSnapshotAndDiffAsync(
                moduleId, context, resolved.MountPoint, resolved.TargetSubPath, snap, remaining, reportedPaths, ct,
                runDiff: !skipDiff, runQuickLook: runQuickLookHere);
            facts.AddRange(snapFacts);
            anyTruncated |= truncated;
            examinedSnapshots++;
            if (runQuickLookHere)
                quickLookPending = false;
            // Diff already skipped and QuickLook already attempted once: nothing further this loop
            // can usefully do — mounting additional snapshots would only re-read the same cache.
            if (skipDiff && !quickLookPending)
                break;
        }

        // F11: an investigator quotes this line — a truncated/partial run must say so, not read like
        // a clean, complete "0 found" result.
        var partialNote = anyTruncated ? " — partial (time-budget truncated; more deleted files may exist)" : "";
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Snapshot recovery checked {examinedSnapshots} of {snapshots.Count} local snapshots. APFS FileVault snapshot mount-and-diff: unlocked, ran against {examinedSnapshots} of {snapshots.Count} " +
            $"local snapshot(s) of '{resolved.VolumeName ?? resolved.MountPoint}' — {facts.Count} artifact(s) " +
            $"recovered (deleted-file diff{(skipDiff ? " SKIPPED, raw tier already succeeded" : "")} + QuickLook " +
            $"thumbnail cache; genuine plaintext, read through the OS's own already-unwrapped decryption path)" +
            $"{partialNote}.");
        return facts;
    }

    // F7: resolve an arbitrary path's own APFS container the same way --target's is resolved, so the
    // mount tier can refuse when --output collides with --target (both on the SAME seized machine).
    private static async Task<string?> ResolveContainerRefAsync(string moduleId, CollectionContext context, string path, CancellationToken ct)
    {
        var full = Path.GetFullPath(path);
        var (sexit, sout, _) = await SafeRunAsync(moduleId, context, "/usr/bin/stat", new[] { "-f", "%Sd", full }, "Output Device Resolve", ct);
        var dev = sexit == 0 ? sout.Trim() : "";
        if (!dev.StartsWith("disk", StringComparison.Ordinal) || !dev.All(char.IsAsciiLetterOrDigit))
            return null;
        var (dexit, dout, _) = await SafeRunAsync(moduleId, context, "/usr/sbin/diskutil", new[] { "info", "/dev/" + dev }, "Output Device Resolve", ct);
        if (dexit != 0) return null;
        var cref = ParseDiskutilInfo(dout).ContainerRef;
        return IsValidContainerRef(cref) ? cref : null;
    }

    // internal (not private): lets a test pin the F7 container-id extraction directly.
    internal static string? ContainerRefFromDevicePath(string rawDevice) =>
        rawDevice.StartsWith("/dev/", StringComparison.Ordinal) ? rawDevice["/dev/".Length..] : null;

    // §10.13: block device ("/dev/diskN") → character/raw device ("/dev/rdiskN") for the open call
    // ONLY — never mutates what's stored/compared elsewhere (ContainerRefFromDevicePath above,
    // every disclosure string) which all still expect the plain "/dev/diskN" shape. Only applies
    // to the exact "diskN" container-ref shape F4's ContainerRefPattern already validates — an
    // operator-typed raw image file path (ResolveTargetAsync's File.Exists passthrough) is not a
    // BSD disk device at all and must be opened completely unchanged.
    // internal (not private): lets a test pin the transform without a real device node.
    internal static string ToCharacterDevice(string device)
    {
        const string prefix = "/dev/";
        if (!device.StartsWith(prefix, StringComparison.Ordinal))
            return device;
        var rest = device[prefix.Length..];
        return IsValidContainerRef(rest) ? prefix + "r" + rest : device;
    }

    // ---- orchestration: container → container-omap → volume superblock summary -------------------

    private static void SurfaceRecoveryState(string moduleId, Stream dev, CollectionContext context, List<Fact> facts)
    {
        var block0 = ReadAt(dev, 0, 4096);
        var nx = block0 is null ? null : ParseContainerSuperblock(block0);
        if (nx is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "APFS recovery found no disk structure to read. No NXSB container superblock at offset 0 (FileVault-encrypted, or the device " +
                "starts with a GPT/partition wrapper rather than the raw container) — skipped.");
            return;
        }
        var c = nx.Value;

        // Container object map (FIXED-KV) → resolve the first volume's superblock block.
        long volSuperblockBlock = ResolveViaOmap(dev, c.OmapOid, c.FsOid0, c.BlockSize);
        var apsbBytes = volSuperblockBlock == 0 ? null : ReadBlockBytes(dev, volSuperblockBlock, c.BlockSize);
        var vol = apsbBytes is null ? null : ParseVolumeSuperblock(apsbBytes);
        if (vol is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "APFS recovery could read the container but not the volume. The container parsed but the volume superblock was not resolvable (multi-level " +
                "container omap, or FileVault-encrypted) — emitting container-level artifacts only.");
            facts.Add(new Fact(moduleId, SubVolume, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["container"] = "APFS", ["block_size"] = c.BlockSize.ToString(), ["next_xid"] = c.NextXid.ToString(),
                    ["note"] = "Volume superblock not resolvable in this pass (see Scan Activity Log).",
                }));
            return;
        }
        var v = vol.Value;

        // Volume summary (recovery surface).
        facts.Add(new Fact(moduleId, SubVolume, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["volume_name"] = v.Name,
                ["files"] = v.NumFiles.ToString(),
                ["directories"] = v.NumDirectories.ToString(),
                ["snapshots"] = v.NumSnapshots.ToString(),
                ["encryption"] = "If FileVault-encrypted, these counts would be unreadable — readable values mean a " +
                                 "decrypted/mounted or never-encrypted volume.",
            }));

        // Per-file recovery: walk the LIVE FS tree, then each snapshot's FS tree; a path present in a
        // snapshot but absent live = a file deleted since that snapshot (recoverable from it).
        var live = WalkVolumeFiles(dev, v.VolOmapOid, v.RootTreeOid, c.BlockSize);
        var snaps = EnumerateSnapshots(dev, v.VolOmapOid, v.SnapMetaTreeOid, c.BlockSize);
        if (snaps.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS volume '{v.Name}' has no snapshots to compare. It has no enumerable snapshots (none taken, purged, or a " +
                "multi-level snapshot tree) — no snapshot-diff recovery surface. Carving (Lab) is " +
                "the metadata-free fallback. Live-tree walk saw " + live.Count + " path(s).");
        }
        // An EMPTY live walk means the live tree was unreadable (multi-level B-tree root → empty dict),
        // NOT that the volume is empty. Diffing against it would report EVERY snapshot path as deleted.
        // Refuse the diff rather than fabricate.
        if (live.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "APFS snapshot comparison was refused because no live paths were read. The live FS-tree walk resolved 0 paths (a " +
                "multi-level B-tree root this round cannot descend, not an empty volume). Diffing against an " +
                "empty live set would report every snapshot entry as a deleted file. No deleted-file artifacts are " +
                "emitted from the raw tier; this is a disclosed under-report, never a fabricated recovery.");
            return;
        }

        // F10: newest-first, so DiffSnapshotsAgainstLive's dedup attributes a deleted path to the
        // snapshot closest to when it actually vanished, not just whichever the B-tree happened to
        // enumerate first (the raw tier has the same "N snapshots, N duplicate facts" shape as the
        // mount tier without this).
        var perSnapshot = snaps.OrderByDescending(s => s.Xid).Select(s =>
        {
            long apsbBlk = ResolveViaOmap(dev, c.OmapOid, s.SblockOid, c.BlockSize);
            var sApsb = apsbBlk == 0 ? null : ReadBlockBytes(dev, apsbBlk, c.BlockSize);
            var sv = sApsb is null ? null : ParseVolumeSuperblock(sApsb);
            return (s.Name, Files: sv is null
                ? new Dictionary<string, FsFile>(StringComparer.Ordinal)
                : WalkVolumeFiles(dev, sv.Value.VolOmapOid, sv.Value.RootTreeOid, c.BlockSize));
        });
        var deleted = DiffSnapshotsAgainstLive(moduleId, live, perSnapshot, out var unresolvedPaths);
        facts.AddRange(deleted);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"APFS recovery found {deleted.Count} deleted file(s) by comparing {snaps.Count} snapshot(s). Recovered by snapshot-vs-live " +
            $"diff (live tree resolved {live.Count} path(s), cross-snapshot deduplicated)." +
            (unresolvedPaths > 0
                ? $" {unresolvedPaths} snapshot entr(ies) were skipped since their parent chain did not resolve to the volume root — their paths are not comparable across trees, so reporting them as deleted would be a guess."
                : "") +
            " note (disclosed): the FS/omap B-tree walk resolves single-leaf trees (validated against a real " +
            "hdiutil APFS image); multi-level B-tree descent for large volumes is the next refinement — a large " +
            "volume may under-report until then.");
    }

    // ---- APFS traversal (device I/O; leaf-level validated against a real image) ------------------

    internal sealed record FsFile(long Inode, string Path, string? Name, ushort Mode, long Create,
        long Mod, long Change, long Access, List<(long Phys, long Len)> Extents, bool IsDir,
        bool PathComplete = true);

    /// <summary>Resolve a virtual object id to its physical block via an object map: read the omap object
    /// → its B-tree root (fixed-KV) → find the (oid) key → return omap_val.paddr. Single-leaf omap (the
    /// validated case); a multi-level omap returns 0 (disclosed).
    /// internal (not private): AllocationMap.Apfs.cs reuses this for the §4.5 per-volume encryption
    /// caveat — pass a <see cref="SplicedStream"/> over (volumeOffset, volumeLength) as <paramref
    /// name="dev"/> when the container is not at stream offset 0 (a GPT-embedded APFS partition),
    /// since every read in here is an offset ABSOLUTE within <paramref name="dev"/>.</summary>
    internal static long ResolveViaOmap(Stream dev, long omapObjOid, long targetOid, int bs)
    {
        var om = ReadBlockBytes(dev, omapObjOid, bs);
        if (om is null || om.Length < 0x38) return 0;
        long treeOid = (long)BinaryPrimitives.ReadUInt64LittleEndian(om.AsSpan(0x30)); // om_tree_oid
        var node = ReadBlockBytes(dev, treeOid, bs);
        if (node is null) return 0;
        foreach (var (k, val) in ParseFixedKvLeaf(node, bs, 16, 16))
            if ((long)BinaryPrimitives.ReadUInt64LittleEndian(k) == targetOid)
                return (long)BinaryPrimitives.ReadUInt64LittleEndian(val.AsSpan(8)); // omap_val.paddr
        return 0;
    }

    /// <summary>Walk a volume's FS-records B-tree leaf → path→file map. Joins DIR_REC (name→child) with
    /// INODE (metadata) and FILE_EXTENT (content extents), reconstructing paths via the parent chain.</summary>
    private static Dictionary<string, FsFile> WalkVolumeFiles(Stream dev, long volOmapOid, long rootOid, int bs)
    {
        long rootPaddr = ResolveViaOmap(dev, volOmapOid, rootOid, bs);
        var node = rootPaddr == 0 ? null : ReadBlockBytes(dev, rootPaddr, bs);
        return node is null ? new Dictionary<string, FsFile>(StringComparer.Ordinal) : BuildFilesFromLeaf(node, bs);
    }

    /// <summary>Decode an APFS FS-records B-tree LEAF node → path→file map. Pure (no I/O): joins DIR_REC
    /// (name→child), INODE (metadata), and FILE_EXTENT (content extents) records and reconstructs paths
    /// via the parent chain. Validated against a real hdiutil APFS image's leaf layout.</summary>
    internal static Dictionary<string, FsFile> BuildFilesFromLeaf(byte[] node, int bs)
    {
        var files = new Dictionary<string, FsFile>(StringComparer.Ordinal);
        var childInfo = new Dictionary<long, (long Parent, string Name)>();
        var inodes = new Dictionary<long, (ushort Mode, long Cr, long Mo, long Ch, long Ac)>();
        var extents = new Dictionary<long, List<(long, long)>>();

        foreach (var (k, val) in ParseBTreeLeafEntries(node, bs))
        {
            if (k.Length < 8) continue;
            ulong hdr = BinaryPrimitives.ReadUInt64LittleEndian(k);
            int type = (int)((hdr >> 60) & 0xF);
            long oid = (long)(hdr & 0x0FFFFFFFFFFFFFFF);
            switch (type)
            {
                case JTypeDirRec when k.Length >= 12 && val.Length >= 8:
                    int nl = (int)BinaryPrimitives.ReadUInt32LittleEndian(k.AsSpan(8)) & 0x3FF; // name_len (low 10 bits)
                    if (12 + nl <= k.Length)
                        childInfo[(long)BinaryPrimitives.ReadUInt64LittleEndian(val)] =
                            (oid, System.Text.Encoding.UTF8.GetString(k, 12, nl).TrimEnd('\0'));
                    break;
                case JTypeInode when val.Length >= 0x32:
                    inodes[oid] = (BinaryPrimitives.ReadUInt16LittleEndian(val.AsSpan(0x30)),
                        (long)BinaryPrimitives.ReadUInt64LittleEndian(val.AsSpan(0x10)),
                        (long)BinaryPrimitives.ReadUInt64LittleEndian(val.AsSpan(0x18)),
                        (long)BinaryPrimitives.ReadUInt64LittleEndian(val.AsSpan(0x20)),
                        (long)BinaryPrimitives.ReadUInt64LittleEndian(val.AsSpan(0x28)));
                    break;
                case JTypeFileExtent when val.Length >= 16:
                    long len = (long)(BinaryPrimitives.ReadUInt64LittleEndian(val) & 0x00FF_FFFF_FFFF_FFFF);
                    if (!extents.TryGetValue(oid, out var el)) { el = new(); extents[oid] = el; }
                    el.Add(((long)BinaryPrimitives.ReadUInt64LittleEndian(val.AsSpan(8)), len));
                    break;
            }
        }

        foreach (var (inode, m) in inodes)
        {
            childInfo.TryGetValue(inode, out var ci);
            extents.TryGetValue(inode, out var ex);
            var (path, complete) = BuildPath(inode, childInfo);
            files[path] = new FsFile(inode, path, ci.Name, m.Mode, m.Cr, m.Mo, m.Ch, m.Ac,
                ex ?? new(), (m.Mode & 0xF000) == 0x4000, complete);
        }
        return files;
    }

    /// <summary>Rebuilds a path from the parent chain. <c>Complete</c> is false when the chain did NOT
    /// terminate at the root inode (a parent's DIR_REC lives in another leaf) — such a path is truncated
    /// and NOT comparable across trees, so it must never be diffed into a deletion.</summary>
    internal static (string Path, bool Complete) BuildPath(long inode, Dictionary<long, (long Parent, string Name)> childInfo)
    {
        if (inode == ApfsRootDirInode) return ("/", true);
        var parts = new List<string>();
        long cur = inode;
        var complete = false;
        for (int guard = 0; guard < 256 && childInfo.TryGetValue(cur, out var ci); guard++)
        {
            parts.Add(ci.Name);
            cur = ci.Parent;
            if (cur == ApfsRootDirInode) { complete = true; break; }
        }
        parts.Reverse();
        return ("/" + string.Join("/", parts), complete);
    }

    // F13: was a hand-inlined duplicate of ParseSnapMetadata below (untested, and weaker — no bounds
    // guard on val.Length before the name-length read). Now calls the tested parser instead.
    private static List<(long Xid, long SblockOid, string Name)> EnumerateSnapshots(Stream dev, long volOmapOid, long snapOid, int bs)
    {
        var res = new List<(long, long, string)>();
        long paddr = ResolveViaOmap(dev, volOmapOid, snapOid, bs);
        var node = paddr == 0 ? null : ReadBlockBytes(dev, paddr, bs);
        if (node is null) return res;
        foreach (var (k, val) in ParseBTreeLeafEntries(node, bs))
        {
            if (k.Length < 8) continue;
            ulong hdr = BinaryPrimitives.ReadUInt64LittleEndian(k);
            if ((int)((hdr >> 60) & 0xF) != JTypeSnapMetadata) continue;
            long xid = (long)(hdr & 0x0FFFFFFFFFFFFFFF);
            var parsed = ParseSnapMetadata(val);
            if (parsed is null) continue; // undersized/malformed record — skip, never guess a name
            res.Add((xid, parsed.Value.SblockOid, parsed.Value.Name));
        }
        return res;
    }

    private static Fact DeletedFileFact(string moduleId, string snapshot, FsFile f) =>
        new(moduleId, "APFS Snapshot (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["path"] = f.Path,
                ["file_name"] = f.Name,
                ["inode"] = f.Inode.ToString(),
                ["from_snapshot"] = snapshot,
                ["is_directory"] = f.IsDir ? "true" : "false",
                ["mode_octal"] = Convert.ToString(f.Mode & 0xFFF, 8),
                ["created_utc"] = ApfsIso(f.Create),
                ["modified_utc"] = ApfsIso(f.Mod),
                ["changed_utc"] = ApfsIso(f.Change),
                ["accessed_utc"] = ApfsIso(f.Access),
                ["extents"] = f.Extents.Count == 0 ? null : string.Join("; ", f.Extents.Select(e => $"blk {e.Phys} x{e.Len}B")),
                ["recoverable"] = "true",
                ["source"] = "APFS snapshot-vs-live diff (present in snapshot, absent in live volume)",
            });

    /// <summary>Pure diff (no I/O — directly testable without a device/root). Refuses outright when
    /// <paramref name="live"/> is empty (F3 — an empty live set must never read as "everything in
    /// every snapshot was deleted"). Otherwise walks <paramref name="snapshotsNewestFirst"/> in the
    /// given order, deduplicating each path to its first (newest) occurrence (F10).</summary>
    internal static List<Fact> DiffSnapshotsAgainstLive(
        string moduleId, Dictionary<string, FsFile> live,
        IEnumerable<(string Name, Dictionary<string, FsFile> Files)> snapshotsNewestFirst,
        out int unresolvedPaths)
    {
        var facts = new List<Fact>();
        unresolvedPaths = 0;
        if (live.Count == 0)
            return facts;
        var reported = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (name, files) in snapshotsNewestFirst)
            foreach (var (path, f) in files)
            {
                if (path == "/" || f.IsDir || live.ContainsKey(path)) continue;
                if (!f.PathComplete) { unresolvedPaths++; continue; } // F3: truncated parent chain — not comparable
                if (!reported.Add(path)) continue; // F10: already reported from a newer snapshot
                facts.Add(DeletedFileFact(moduleId, name, f));
            }
        return facts;
    }

    // D3: raw on-disk APFS metadata is attacker-controlled; a crafted/corrupt nanosecond value
    // degrades this one field to null instead of throwing out of the fact-building loop.
    private static string? ApfsIso(long nanos) => EpochTime.FromUnixMilliseconds(nanos / 1_000_000)?.UtcDateTime.ToString("O");

    // ---- pure parsers (no I/O — the tested core) ------------------------------------------------

    internal readonly record struct ObjPhys(ushort Type, uint Subtype, long Oid, long Xid);

    /// <summary>Parse the 32-byte obj_phys header every APFS object starts with.</summary>
    internal static ObjPhys ParseObjPhys(ReadOnlySpan<byte> b) => new(
        Type: (ushort)(BinaryPrimitives.ReadUInt32LittleEndian(b[0x18..]) & 0xFFFF),
        Subtype: BinaryPrimitives.ReadUInt32LittleEndian(b[0x1C..]),
        Oid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x08..]),
        Xid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x10..]));

    /// <param name="BlockCount">nx_block_count — total container blocks (AllocationMap.Apfs.cs A13).</param>
    /// <param name="IncompatFeatures">nx_incompatible_features — bit 0x100 is Fusion (AllocationMap
    /// A6).</param>
    /// <param name="XpDescBlocks">nx_xp_desc_blocks — high bit set means the checkpoint descriptor area
    /// is B-tree-mapped, not a flat ring (AllocationMap A2); low 31 bits are the ring's block count.</param>
    /// <param name="XpDataBlocks">nx_xp_data_blocks — same high-bit convention, for the data area.</param>
    /// <param name="XpDescBase">nx_xp_desc_base — first absolute block of the checkpoint descriptor ring.</param>
    /// <param name="XpDataBase">nx_xp_data_base — first absolute block of the checkpoint data ring, where
    /// ephemeral objects (the space manager, its free queues) live and WRAP within the ring.</param>
    /// <param name="XpDescIndex">nx_xp_desc_index — this checkpoint's first descriptor-ring slot.</param>
    /// <param name="XpDescLen">nx_xp_desc_len — this checkpoint's slot count (checkpoint-map block(s) then
    /// this NXSB copy itself, last).</param>
    /// <param name="SpacemanOid">nx_spaceman_oid — ephemeral oid, resolved via the checkpoint map.</param>
    /// <param name="FsOids">nx_fs_oid[0..nx_max_file_systems) — every volume superblock's oid, for the
    /// §4.5 per-volume encryption caveat (index 0 is also <see cref="FsOid0"/>, kept for existing
    /// callers).</param>
    internal readonly record struct ContainerSuperblock(
        int BlockSize, long OmapOid, long FsOid0, long NextXid,
        long BlockCount = 0, ulong IncompatFeatures = 0,
        long XpDescBlocks = 0, long XpDataBlocks = 0, long XpDescBase = 0, long XpDataBase = 0,
        long XpDescIndex = 0, long XpDescLen = 0, long SpacemanOid = 0,
        IReadOnlyList<long>? FsOids = null);

    /// <summary>Parse the APFS container superblock (nx_superblock_t). Returns null if the magic is wrong.
    /// Reused both by the existing raw-recovery tier (which only needs the first four fields) and by
    /// AllocationMap.Apfs.cs's free-space traversal (which needs the rest) — one NXSB parser, not two.</summary>
    internal static ContainerSuperblock? ParseContainerSuperblock(ReadOnlySpan<byte> b)
    {
        if (b.Length < 0x620 || BinaryPrimitives.ReadUInt32LittleEndian(b[0x20..]) != NxsbMagic)
            return null;
        int blockSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(b[0x24..]);
        if (blockSize is < 512 or > (1 << 20))
            return null;
        int maxFs = (int)BinaryPrimitives.ReadUInt32LittleEndian(b[0xB4..]);
        var fsOids = new List<long>(Math.Clamp(maxFs, 0, 100));
        for (int i = 0; i < maxFs && i < 100; i++)
            fsOids.Add((long)BinaryPrimitives.ReadUInt64LittleEndian(b[(0xB8 + i * 8)..]));
        return new ContainerSuperblock(
            BlockSize: blockSize,
            OmapOid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0xA0..]),   // nx_omap_oid
            FsOid0: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0xB8..]),    // nx_fs_oid[0]
            NextXid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x60..]),   // nx_next_xid
            BlockCount: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x28..]),
            IncompatFeatures: BinaryPrimitives.ReadUInt64LittleEndian(b[0x40..]),
            XpDescBlocks: BinaryPrimitives.ReadUInt32LittleEndian(b[0x68..]),
            XpDataBlocks: BinaryPrimitives.ReadUInt32LittleEndian(b[0x6C..]),
            XpDescBase: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x70..]),
            XpDataBase: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x78..]),
            XpDescIndex: BinaryPrimitives.ReadUInt32LittleEndian(b[0x88..]),
            XpDescLen: BinaryPrimitives.ReadUInt32LittleEndian(b[0x8C..]),
            SpacemanOid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x98..]),
            FsOids: fsOids);
    }

    /// <param name="FsFlags">apfs_fs_flags @0x108 — bit 0x1 is APFS_FS_UNENCRYPTED (AllocationMap.Apfs.cs
    /// §4.5's per-volume encryption caveat).</param>
    internal readonly record struct VolumeSuperblock(
        string Name, long NumFiles, long NumDirectories, long NumSnapshots,
        long SnapMetaTreeOid, long RootTreeOid, long VolOmapOid, ulong FsFlags = 0, int Role = 0);

    /// <summary>Parse an APFS volume superblock (apfs_superblock_t). Offsets are pinned to Apple's layout
    /// AND empirically validated against a real hdiutil APFS image (meta_crypto = 20 bytes → omap_oid@0x80,
    /// root_tree@0x88, snap_meta_tree@0x98; counters at 0xB8+; volname at 0x2C0). Null on bad magic.</summary>
    internal static VolumeSuperblock? ParseVolumeSuperblock(ReadOnlySpan<byte> b)
    {
        if (b.Length < 0x3C0 || BinaryPrimitives.ReadUInt32LittleEndian(b[0x20..]) != ApsbMagic)
            return null;
        var nameBytes = b.Slice(0x2C0, 256);
        int nul = nameBytes.IndexOf((byte)0);
        var name = System.Text.Encoding.UTF8.GetString(nul >= 0 ? nameBytes[..nul] : nameBytes);
        return new VolumeSuperblock(
            Name: name,
            NumFiles: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0xB8..]),        // apfs_num_files
            NumDirectories: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0xC0..]),  // apfs_num_directories
            NumSnapshots: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0xD8..]),    // apfs_num_snapshots
            SnapMetaTreeOid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x98..]), // apfs_snap_meta_tree_oid
            RootTreeOid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x88..]),     // apfs_root_tree_oid
            VolOmapOid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x80..]),      // apfs_omap_oid
            FsFlags: BinaryPrimitives.ReadUInt64LittleEndian(b[0x108..]),              // apfs_fs_flags
            Role: b.Length >= 0x3C6 ? BinaryPrimitives.ReadUInt16LittleEndian(b[0x3C4..]) : 0);   // apfs_role
    }

    /// <summary>Iterate a FIXED-KV-size B-tree LEAF node (btn_flags &amp; BTNODE_FIXED_KV_SIZE). Object maps
    /// use these: 4-byte TOC (<c>kvoff_t</c>), fixed 16-byte key (oid+xid) / 16-byte value
    /// (flags+size+paddr). Validated against a real APFS image's container + volume object maps.</summary>
    internal static IReadOnlyList<(byte[] Key, byte[] Val)> ParseFixedKvLeaf(byte[] node, int blockSize, int keySize, int valSize)
    {
        var result = new List<(byte[], byte[])>();
        if (node.Length < 0x38) return result;
        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x20));
        if ((flags & BtnodeLeaf) == 0) return result;
        int nkeys = (int)BinaryPrimitives.ReadUInt32LittleEndian(node.AsSpan(0x24));
        int tocStart = 0x38 + BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x28));
        int keyAreaStart = tocStart + BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x2A));
        int valAreaEnd = blockSize - ((flags & BtnodeRoot) != 0 ? 40 : 0);
        if (nkeys < 0 || nkeys > 200_000) return result;
        for (int i = 0; i < nkeys; i++)
        {
            int e = tocStart + i * 4; // kvoff_t { u16 k; u16 v }
            if (e + 4 > node.Length) break;
            int keyPos = keyAreaStart + BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(e));
            int valPos = valAreaEnd - BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(e + 2));
            if (keyPos < 0 || keyPos + keySize > node.Length || valPos < 0 || valPos + valSize > node.Length)
                continue;
            result.Add((node[keyPos..(keyPos + keySize)], node[valPos..(valPos + valSize)]));
        }
        return result;
    }

    /// <summary>Iterate a variable-KV B-tree LEAF node's (key,value) entries. TOC of kvloc_t at btn_data
    /// (0x38+table_space.off); keys grow down from the key area, values grow up from the node end (minus the
    /// 40-byte btree_info trailer on a root node). Returns empty for a non-leaf node.</summary>
    internal static IReadOnlyList<(byte[] Key, byte[] Val)> ParseBTreeLeafEntries(byte[] node, int blockSize)
    {
        var result = new List<(byte[], byte[])>();
        if (node.Length < 0x38)
            return result;
        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x20));
        if ((flags & BtnodeLeaf) == 0)
            return result; // index node — descent deferred to the traversal round
        int nkeys = (int)BinaryPrimitives.ReadUInt32LittleEndian(node.AsSpan(0x24));
        int tocOff = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x28));
        int tocLen = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x2A));
        int tocStart = 0x38 + tocOff;
        int keyAreaStart = tocStart + tocLen;
        int valAreaEnd = blockSize - ((flags & BtnodeRoot) != 0 ? 40 : 0);
        if (nkeys < 0 || nkeys > 100_000)
            return result;

        for (int i = 0; i < nkeys; i++)
        {
            int e = tocStart + i * 8; // kvloc_t: {k.off u16, k.len u16, v.off u16, v.len u16}
            if (e + 8 > node.Length) break;
            int kOff = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(e));
            int kLen = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(e + 2));
            int vOff = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(e + 4));
            int vLen = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(e + 6));
            int keyPos = keyAreaStart + kOff;
            int valPos = valAreaEnd - vOff;
            if (keyPos < 0 || keyPos + kLen > node.Length || valPos < 0 || valPos + vLen > node.Length || kLen < 0 || vLen < 0)
                continue;
            result.Add((node[keyPos..(keyPos + kLen)], node[valPos..(valPos + vLen)]));
        }
        return result;
    }

    /// <summary>Parse a j_snap_metadata_val → (snapshot name, sblock_oid, create/change time). Layout:
    /// extentref_tree_oid(8) sblock_oid(8) create_time(8) change_time(8) inum(8) extentref_tree_type(4)
    /// flags(4) name_len(2) name[]. Times are APFS nanoseconds since the Unix epoch. THE tested parser —
    /// EnumerateSnapshots calls this rather than re-implementing the same decode (F13).</summary>
    internal static (string Name, long SblockOid, DateTimeOffset? Create, DateTimeOffset? Change)? ParseSnapMetadata(ReadOnlySpan<byte> val)
    {
        if (val.Length < 0x2E)
            return null;
        long sblockOid = (long)BinaryPrimitives.ReadUInt64LittleEndian(val[0x08..]);
        long createNs = (long)BinaryPrimitives.ReadUInt64LittleEndian(val[0x10..]);
        long changeNs = (long)BinaryPrimitives.ReadUInt64LittleEndian(val[0x18..]);
        int nameLen = BinaryPrimitives.ReadUInt16LittleEndian(val[0x2C..]);
        if (nameLen <= 0 || 0x2E + nameLen > val.Length)
            return null;
        var name = System.Text.Encoding.UTF8.GetString(val.Slice(0x2E, nameLen)).TrimEnd('\0');
        return (name, sblockOid, FromApfsNanos(createNs), FromApfsNanos(changeNs));
    }

    // D3: raw on-disk APFS metadata is attacker-controlled; an out-of-range nanosecond value
    // degrades to null rather than throwing out of ParseSnapMetadata (which would abort the whole
    // snapshot enumeration, not just this one snapshot's timestamps).
    private static DateTimeOffset? FromApfsNanos(long ns) => EpochTime.FromUnixMilliseconds(ns / 1_000_000);

    // ---- device I/O helpers (macOS-only; not unit-tested here) -----------------------------------

    private static byte[]? ReadBlockBytes(Stream dev, long block, int blockSize) =>
        block <= 0 ? null : ReadAt(dev, block * blockSize, blockSize);

    private static byte[]? ReadAt(Stream s, long offset, int count)
    {
        try
        {
            s.Seek(offset, SeekOrigin.Begin);
            var buf = new byte[count];
            int read = 0;
            while (read < count)
            {
                int n = s.Read(buf, read, count - read);
                if (n == 0) return read == 0 ? null : buf;
                read += n;
            }
            return buf;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException) { return null; }
    }

    // ---- §5 (Q1): folder/mountpoint → device resolve via `diskutil info` -------------------------

    /// <summary>Raw container device for the existing raw tier, plus (if resolved via a folder target)
    /// the live mount point + volume name the mount tier needs.</summary>
    /// <param name="TargetSubPath">--target's path relative to MountPoint, or null when --target IS the volume root.</param>
    internal readonly record struct ResolvedTarget(string RawDevice, string? MountPoint, string? VolumeName, string? TargetSubPath = null,
        string? VolumeDevice = null, string? PhysicalStore = null, bool DiskImage = false);

    /// <summary>--target relative to the volume mount point, or null for the volume root itself. Scopes the
    /// snapshot walk so the time budget is spent where the investigator pointed, not on /System.</summary>
    internal static string? RelativeTargetSubPath(string mountPoint, string fullTarget)
    {
        var rel = Path.GetRelativePath(mountPoint, fullTarget);
        if (rel is not ("." or "") && !rel.StartsWith("..", StringComparison.Ordinal) && !Path.IsPathRooted(rel))
            return Directory.Exists(Path.Combine(mountPoint, rel)) ? rel : null; // F8: validate this branch too, not just the firmlink one
        // macOS firmlink: /Users/x is PHYSICALLY <DataMount>/Users/x (same inode) but is presented under
        // the System volume's /, so GetRelativePath escapes with "..". Map by stripping the leading slash.
        var firmlinked = fullTarget.TrimStart('/');
        return firmlinked.Length > 0 && Directory.Exists(Path.Combine(mountPoint, firmlinked)) ? firmlinked : null;
    }

    // F4: a container id must look like "disk3" — guards the raw device open, mount_apfs's source arg,
    // and the live-baseline path from a forged diskutil-output line (e.g. an embedded newline in a
    // crafted external volume's name).
    private static readonly System.Text.RegularExpressions.Regex ContainerRefPattern =
        new(@"^disk[0-9]+$", System.Text.RegularExpressions.RegexOptions.Compiled);

    // internal (not private): lets a test pin the F4 forged-diskutil-line rejection directly.
    internal static bool IsValidContainerRef(string? cref) => cref is { Length: > 0 } && ContainerRefPattern.IsMatch(cref);

    // F4/F8: only an existing, absolute directory counts — never a bare parsed string, never a guess.
    internal static string? ValidatedMountPoint(string? mp) =>
        mp is { Length: > 0 } && Path.IsPathRooted(mp) && Directory.Exists(mp) ? mp : null;

    internal static Task<ResolvedTarget?> ResolveTargetAsync(string moduleId, CollectionContext context, CancellationToken ct)
        => ResolvePathAsync(moduleId, context, context.TargetPath, ct);

    /// <summary>Resolve ANY path (the carve guard resolves --output with it) to its container/volume.</summary>
    internal static async Task<ResolvedTarget?> ResolvePathAsync(string moduleId, CollectionContext context, string target, CancellationToken ct, string role = "target")
    {
        if (target.StartsWith("/dev/", StringComparison.Ordinal) || File.Exists(target))
            return new ResolvedTarget(target, null, null);
        if (!Directory.Exists(target))
            return null;

        var full = Path.GetFullPath(target);

        // `stat -f %Sd` names the device ACTUALLY holding the path. Required on modern macOS: walking up
        // to the nearest diskutil-recognised ancestor lands on '/' (the System volume), but /Users is
        // physically on the Data volume via firmlink — so the walk-up resolves the WRONG volume.
        var (sexit, sout, _) = await SafeRunAsync(moduleId, context, "/usr/bin/stat",
            new[] { "-f", "%Sd", full }, "APFS Device Resolve", ct);
        var dev = sexit == 0 ? sout.Trim() : "";
        if (dev.StartsWith("disk", StringComparison.Ordinal) && dev.All(char.IsAsciiLetterOrDigit))
        {
            var (dexit, dout, _) = await SafeRunAsync(moduleId, context, "/usr/sbin/diskutil",
                new[] { "info", "/dev/" + dev }, "APFS Folder Resolve", ct);
            if (dexit == 0)
            {
                var di = ParseDiskutilInfo(dout);
                var validMp = ValidatedMountPoint(di.MountPoint);
                if (IsValidContainerRef(di.ContainerRef) && validMp is not null)
                {
                    var sub = RelativeTargetSubPath(validMp, full);
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"The {role} was matched to its APFS volume. {role} '{target}' resolved via 'stat -f %Sd' → /dev/{dev} → container " +
                        $"/dev/{di.ContainerRef}, volume '{di.VolumeName}' mounted at '{validMp}'" +
                        (sub is null ? $" ({role} is the volume root)." : $", {role} subtree '{sub}'."));
                    return new ResolvedTarget($"/dev/{di.ContainerRef}", validMp, di.VolumeName, sub, dev, di.PhysicalStore, di.IsDiskImage);
                }
            }
        }

        // Fallback: walk up to the nearest ancestor `diskutil info` recognises (bounded).
        var candidate = full;
        for (int guard = 0; guard < 64; guard++)
        {
            var (exit, stdout, _) = await SafeRunAsync(moduleId, context, "/usr/sbin/diskutil",
                new[] { "info", candidate }, "APFS Folder Resolve", ct);
            if (exit == 0)
            {
                var info = ParseDiskutilInfo(stdout);
                if (IsValidContainerRef(info.ContainerRef))
                {
                    // F8: never invent a mount point from the walked-up ancestor path (that resolved the
                    // WRONG volume — e.g. "/" for a Data-volume target). Unvalidated → null → the mount
                    // tier's existing "no live mount point is known" skip, not a bogus mount.
                    var validMp = ValidatedMountPoint(info.MountPoint);
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"The folder {role} was matched to its APFS volume. Folder {role} '{target}' resolved via 'diskutil info {candidate}' " +
                        $"→ container /dev/{info.ContainerRef}" +
                        (validMp is null ? " (no validated live mount point — mount tier will skip)." : $", mount point '{validMp}'."));
                    return new ResolvedTarget($"/dev/{info.ContainerRef}", validMp, info.VolumeName,
                        validMp is null ? null : RelativeTargetSubPath(validMp, Path.GetFullPath(target)), PhysicalStore: info.PhysicalStore, DiskImage: info.IsDiskImage);
                }
            }
            var parent = Path.GetDirectoryName(candidate.TrimEnd(Path.DirectorySeparatorChar));
            if (string.IsNullOrEmpty(parent) || parent == candidate)
                break;
            candidate = parent;
        }
        return null;
    }

    /// <summary>Key fields off `diskutil info` (single-volume key:value form, distinct from `diskutil
    /// apfs list`'s tree form parsed by <see cref="FdeStateParsers.ParseDiskutilApfs"/>).</summary>
    internal readonly record struct DiskutilInfoResult(string? ContainerRef, string? VolumeName, string? MountPoint, string? PhysicalStore = null, bool IsDiskImage = false);

    internal static DiskutilInfoResult ParseDiskutilInfo(string output)
    {
        string? containerRef = null, partOfWhole = null, volumeName = null, mountPoint = null, physicalStore = null;
        bool diskImage = false;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (TryDiskutilField(line, "APFS Container Reference", out var acr)) containerRef = acr;
            else if (TryDiskutilField(line, "APFS Container", out var ac)) containerRef = ac;
            else if (TryDiskutilField(line, "APFS Physical Store", out var ps)) physicalStore = ps;
            else if (TryDiskutilField(line, "Part of Whole", out var pw)) partOfWhole = pw;
            else if ((TryDiskutilField(line, "Protocol", out var proto) || TryDiskutilField(line, "Device / Media Name", out proto))
                     && proto.Contains("Disk Image", StringComparison.OrdinalIgnoreCase)) diskImage = true;
            else if (TryDiskutilField(line, "Volume Name", out var vn)) volumeName = vn;
            else if (TryDiskutilField(line, "Mount Point", out var mp) && !mp.Equals("Not Mounted", StringComparison.OrdinalIgnoreCase))
                mountPoint = mp;
        }
        return new DiskutilInfoResult(containerRef ?? partOfWhole, volumeName, mountPoint, physicalStore, diskImage);
    }

    private static bool TryDiskutilField(string line, string label, out string value)
    {
        value = "";
        if (!line.StartsWith(label + ":", StringComparison.OrdinalIgnoreCase))
            return false;
        value = line[(label.Length + 1)..].Trim();
        return true;
    }

    // ---- Gateway #11 amendment §10 Q5: locked-vs-unlocked, reusing Gateway #5's FDE-state query ---

    private static async Task<bool?> IsVolumeLockedAsync(string moduleId, CollectionContext context, string? volumeName, CancellationToken ct)
    {
        var (fdExit, fdOut, _) = await SafeRunAsync(moduleId, context, "/usr/bin/fdesetup", new[] { "status" }, "FileVault Lock State", ct);
        var systemOn = fdExit == 0 && FdeStateParsers.ParseFdesetupStatus(fdOut).On;
        if (!systemOn)
            return false; // FileVault isn't on system-wide — nothing to be locked.
        if (volumeName is null)
            return null; // can't match a specific volume; proceed, mount degrades honestly if actually locked.

        var (apfsExit, apfsOut, _) = await SafeRunAsync(moduleId, context, "/usr/sbin/diskutil", new[] { "apfs", "list" }, "FileVault Lock State", ct);
        if (apfsExit != 0)
            return null;
        var match = FdeStateParsers.ParseDiskutilApfs(apfsOut).FirstOrDefault(v => string.Equals(v.Name, volumeName, StringComparison.OrdinalIgnoreCase));
        return match.Locked;
    }

    // ---- Gateway #11 amendment §10 Q2/Q6: snapshot enumeration + mount-and-diff ------------------

    // Time-based, not count-based: a real target's file count spans orders of magnitude (a home
    // folder vs. a whole /System/Volumes/Data), so a fixed count either never triggers or always
    // does. A wall-clock budget bounds the operator's wait regardless of target size, and on
    // expiry we keep what was found (partial + disclosed) rather than throwing it all away.
    private static readonly TimeSpan SnapshotWalkBudget = TimeSpan.FromMinutes(5);

    // Measured on macOS/.NET 8: SearchOption.AllDirectories FOLLOWS directory symlinks (walks out of the
    // read-only mount into live storage → fabricated deletions) AND aborts the whole walk on the first
    // unreadable directory. AttributesToSkip stops the escape; IgnoreInaccessible stops the abort.
    private static readonly EnumerationOptions SnapshotWalkOptions = new()
    {
        RecurseSubdirectories = true,
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
    };

    internal static IReadOnlyList<string> ParseTmutilListLocalSnapshots(string output) =>
        output.Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith("Snapshots for", StringComparison.OrdinalIgnoreCase))
            .ToList();

    private static async Task<List<string>> ListLocalSnapshotsAsync(string moduleId, CollectionContext context, string mountPoint, CancellationToken ct)
    {
        var (exit, stdout, _) = await SafeRunAsync(moduleId, context, "/usr/bin/tmutil", new[] { "listlocalsnapshots", mountPoint }, "Local Snapshots", ct);
        return exit == 0 ? ParseTmutilListLocalSnapshots(stdout).ToList() : new List<string>();
    }

    // Full Disk Access probe (§11 amendment, verified on real hardware): TCC.db is readable ONLY
    // by an FDA-holding process, so a tiny read is a reliable, cheap, non-invasive signal. Returns
    // false only on a definite deny (UnauthorizedAccessException); anything else is inconclusive
    // (null) and must NOT block the real mount attempt — a probe that blocks a working mount is
    // worse than no probe.
    // internal (not private): lets a test pin the "never throws" contract directly.
    internal static bool? ProbeFullDiskAccess()
    {
        if (!OperatingSystem.IsMacOS())
            return null;
        // One probe, shared with the GUI/CLI preflight.
        return ForenSight.Core.FullDiskAccess.ProbeTccDb() switch
        {
            ForenSight.Core.FullDiskAccessStatus.Granted => true,
            ForenSight.Core.FullDiskAccessStatus.Denied => false,
            _ => null,
        };
    }

    /// <summary>Three-state liveness: true = present, false = PROVABLY absent, null = cannot determine.</summary>
    internal enum Liveness { Present, ProvablyAbsent, Undeterminable }

    /// <summary>Is a live path present, provably gone, or unknowable? <see cref="File.Exists"/> collapses
    /// EVERY errno (EACCES/ELOOP/ENAMETOOLONG/EIO) into false, so it cannot tell "absent" from "could not
    /// look" — and only genuine absence may be reported as a deletion. Probes the parent directory to tell
    /// them apart; anything indeterminate returns Undeterminable and the caller must NOT emit a fact.</summary>
    internal static Liveness CheckLiveness(string livePath)
    {
        // File.GetAttributes, unlike File.Exists, reports WHY it failed (absent => FileNotFound/DirectoryNotFound; unreadable parent => UnauthorizedAccess).
        // On Unix it stat()s THROUGH a symlink, so a link is detected first with FileInfo.LinkTarget (a pure readlink) and GetAttributes only ever sees non-link components.
        // ponytail: a live process can still swap a directory for a link between two components (TOCTOU); upgrade path is openat with O_NOFOLLOW per component.
        try
        {
            if (OperatingSystem.IsWindows()) { _ = File.GetAttributes(livePath); return Liveness.Present; }
            var full = Path.GetFullPath(livePath);
            if (IsUnderNetworkMount(full)) return Liveness.Undeterminable; // stat'ing under an autofs/NFS/SMB mount can trigger a network mount
            var rest = full.Split('/', StringSplitOptions.RemoveEmptyEntries);
            var cur = "";
            for (int i = 0; i < rest.Length; i++)
            {
                cur += "/" + rest[i];
                var link = new FileInfo(cur).LinkTarget;
                if (link is not null)
                {
                    if (i == rest.Length - 1) return Liveness.Present; // a symlink leaf exists; its target is never examined
                    if (IsOsRootLink(cur, link)) continue; // the OS's own /var, /tmp, /etc
                    return Liveness.Undeterminable; // a symlink parent is never followed
                }
                _ = File.GetAttributes(cur); // absent => FileNotFound/DirectoryNotFound below
            }
            return Liveness.Present;
        }
        catch (FileNotFoundException) { return Liveness.ProvablyAbsent; }
        catch (DirectoryNotFoundException) { return Liveness.ProvablyAbsent; }
        catch (Exception) { return Liveness.Undeterminable; }
    }

    private static readonly string[] NetworkFsTypes = { "autofs", "nfs", "smbfs", "afpfs", "webdav", "cifs", "ftp" };

    // Used when the mount table cannot be read, and always unioned with it.
    private static readonly string[] FallbackNetworkRoots =
    {
        "/net", "/home", "/Network", "/automount",
        "/System/Volumes/Data/net", "/System/Volumes/Data/home", "/System/Volumes/Data/Network", "/System/Volumes/Data/automount",
    };

    private static readonly Lazy<string[]> NetworkRoots = new(LoadNetworkRoots);

    private static bool IsUnderNetworkMount(string full)
    {
        if (!OperatingSystem.IsMacOS()) return false;
        foreach (var r in NetworkRoots.Value)
            if (full.Equals(r, StringComparison.OrdinalIgnoreCase) || full.StartsWith(r.TrimEnd('/') + "/", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "getmntinfo")]
    private static extern int GetMntInfoPlain(out IntPtr buf, int flags);

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "getmntinfo$INODE64")]
    private static extern int GetMntInfo64(out IntPtr buf, int flags);

    // osx-x64's plain getmntinfo returns the legacy 32-bit-inode struct; $INODE64 gives the layout below (arm64's plain symbol already does).
    private static int GetMntInfo(out IntPtr buf, int flags) =>
        System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64
            ? GetMntInfo64(out buf, flags) : GetMntInfoPlain(out buf, flags);

    /// <summary>The kernel mount table as (filesystem type, mount point); empty when unreadable. macOS struct statfs: f_fstypename at 72 (16 bytes), f_mntonname at 88 (1024 bytes), 2168 bytes in all.</summary>
    internal static List<(string Type, string MountPoint)> ReadMountTable()
    {
        var list = new List<(string, string)>();
        if (!OperatingSystem.IsMacOS()) return list;
        try
        {
            int n = GetMntInfo(out var buf, 2 /* MNT_NOWAIT: reads the kernel table, touches no mount */);
            for (int i = 0; i < n; i++)
            {
                var entry = buf + i * 2168;
                var type = System.Runtime.InteropServices.Marshal.PtrToStringUTF8(entry + 72);
                var on = System.Runtime.InteropServices.Marshal.PtrToStringUTF8(entry + 88);
                if (type is not null && on is not null) list.Add((type, on));
            }
        }
        catch (Exception) { /* P/Invoke unavailable: the fallback list stands */ }
        return list;
    }

    private static string[] LoadNetworkRoots()
    {
        var roots = new List<string>(FallbackNetworkRoots);
        foreach (var (type, on) in ReadMountTable())
            if (on.Length > 0 && NetworkFsTypes.Contains(type, StringComparer.OrdinalIgnoreCase)) roots.Add(on);
        return roots.ToArray();
    }

    private static bool IsOsRootLink(string path, string target) =>
        OperatingSystem.IsMacOS() && path is "/var" or "/tmp" or "/etc" && target == "private" + path;

    /// <summary>Kept for callers that only need presence; never use it to conclude a deletion.</summary>
    internal static bool StillLive(string livePath) => CheckLiveness(livePath) != Liveness.ProvablyAbsent;

    internal readonly record struct SnapshotDiffResult(List<Fact> Facts, long Examined, bool Truncated, long Undeterminable);

    /// <summary>The walk/diff core, pulled out of <see cref="MountOneSnapshotAndDiffAsync"/> so it's
    /// directly unit-testable against two REAL directories standing in for "mounted snapshot" and
    /// "live mount point" — no real mount_apfs call, no root (test coverage for F1/F2/F10). Uses
    /// <see cref="SnapshotWalkOptions"/> (F1: never follows a directory symlink out of the snapshot;
    /// F14: EnumerateFiles skips directories without a per-entry Directory.Exists stat) and
    /// <see cref="CheckLiveness"/> (F2: only a PROVEN absence becomes a fact).</summary>
    internal static SnapshotDiffResult WalkAndDiffSnapshot(
        string moduleId, string mountDir, string mountPoint, string walkRoot, string snapshotName,
        TimeSpan walkBudget, HashSet<string> reportedPaths, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        long examined = 0, undeterminable = 0;
        var truncated = false;
        foreach (var snapPath in Directory.EnumerateFiles(walkRoot, "*", SnapshotWalkOptions))
        {
            ct.ThrowIfCancellationRequested();
            if (sw.Elapsed > walkBudget) { truncated = true; break; }
            examined++;
            var relative = Path.GetRelativePath(mountDir, snapPath);
            var livePath = Path.Combine(mountPoint, relative);
            // ONLY a provable absence is a deletion. Undeterminable (unreadable parent, ELOOP,
            // ENAMETOOLONG…) must never be reported — under-report rather than fabricate.
            var liveness = CheckLiveness(livePath);
            if (liveness != Liveness.ProvablyAbsent)
            {
                if (liveness == Liveness.Undeterminable) undeterminable++;
                continue;
            }
            // F10: already reported (this call or an earlier, newer snapshot in this run) — a file
            // deleted once must not become N duplicate facts across N snapshots that all lack it.
            if (!reportedPaths.Add(relative)) continue;

            FileInfo? fi = null;
            try { fi = new FileInfo(snapPath); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            facts.Add(new Fact(moduleId, "APFS Snapshot (Deleted)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["path"] = "/" + relative.Replace('\\', '/'),
                    ["file_name"] = Path.GetFileName(snapPath),
                    ["from_snapshot"] = snapshotName,
                    ["is_directory"] = "false",
                    ["size_bytes"] = fi?.Length.ToString(),
                    ["created_utc"] = fi is null ? null : new DateTimeOffset(fi.CreationTimeUtc).ToString("O"),
                    ["modified_utc"] = fi is null ? null : new DateTimeOffset(fi.LastWriteTimeUtc).ToString("O"),
                    ["recoverable"] = "true",
                    ["source"] = "APFS mounted-snapshot diff (present in mounted read-only snapshot, absent live) — genuine plaintext via the OS's decrypted read path",
                }));
        }
        return new SnapshotDiffResult(facts, examined, truncated, undeterminable);
    }

    // internal (not private): lets the mount-fails-cleanup-still-runs forensic-integrity test call
    // this directly, since the elevation gate at the top of CollectAsync makes it unreachable via
    // the public entry point on any unelevated test host.
    // runDiff/runQuickLook default to the ORIGINAL behaviour (diff on, QuickLook off) so every
    // existing caller — including the forensic-integrity test that pins this function directly —
    // keeps compiling and behaving exactly as before without passing the new arguments.
    internal static async Task<(List<Fact> Facts, bool Truncated)> MountOneSnapshotAndDiffAsync(
        string moduleId, CollectionContext context, string mountPoint, string? targetSubPath, string snapshotName,
        TimeSpan walkBudget, HashSet<string> reportedPaths, CancellationToken ct,
        bool runDiff = true, bool runQuickLook = false)
    {
        var facts = new List<Fact>();
        var mountDir = Path.Combine(context.OutputDirectory, ".forensight-snapshot-mount-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(mountDir);
        var mounted = false;
        var truncated = false;

        try
        {
            var (exit, _, stderr) = await SafeRunAsync(moduleId, context, "/sbin/mount_apfs",
                new[] { "-o", "ro,nobrowse", "-s", snapshotName, mountPoint, mountDir }, "Snapshot Mount", ct);
            if (exit != 0)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"A snapshot could not be mounted. APFS FileVault snapshot mount-and-diff: mount of snapshot '{snapshotName}' failed (exit {exit}" +
                    (stderr.Length > 0 ? $", stderr: '{Truncate(stderr)}'" : "") + ") — " + ExplainMountFailure(stderr));
                return (facts, truncated);
            }
            mounted = true;
            // F6: the finally below cannot run on SIGKILL/power loss — disclose the residue and its
            // recovery command UP FRONT (MemoryAcquirerRunner's pattern for its own irreversible step),
            // since a report generated after a clean run would never mention the risk window at all.
            context.Footprint.Record(FootprintKind.TargetMount, moduleId,
                $"A snapshot was mounted read-only. APFS FileVault snapshot mount-and-diff: mounted snapshot '{snapshotName}' of '{mountPoint}' read-only " +
                $"at '{mountDir}' (mount_apfs -o ro,nobrowse -s). Transient, in-kernel mount-table entry only — zero " +
                "bytes written to the target's persistent disk; unmounted before this module returns. Read-only is " +
                "kernel-enforced (verified on real hardware: a write attempt returns EROFS), not merely this code's " +
                $"discipline. Residue on kill: a SIGKILL or power loss before cleanup leaves this mount on the " +
                $"target — operator recovery: run 'umount {mountDir}' (or 'diskutil unmount force {mountDir}').");

            // QuickLook first (docs/decisions/deleted-file-recovery-quicklook-thumbnails.md §15.4 point
            // 1 — this collector is a CONSUMER of this mount, never mounts anything itself): cheap
            // (a bounded SQLite query per local account), run before the diff walk below so it always
            // gets a chance even if the walk's own time budget runs out.
            if (runQuickLook)
                await ArtifactTierRunner.RunWithScratchDirAsync(context, moduleId, "forensight-quicklook-scratch",
                    async scratchDir => facts.AddRange(
                        await QuickLookThumbnailCollector.CollectFromMountAsync(moduleId, context, mountDir, mountPoint, scratchDir, ct)));

            if (!runDiff)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"A snapshot was not compared with the live files. APFS FileVault snapshot mount-and-diff: snapshot-vs-live diff walk skipped for snapshot " +
                    $"'{snapshotName}' (raw tier already recovered deleted files) — this mount was used for the " +
                    "QuickLook thumbnail-cache tier only.");
            }
            else
            {
                // Streamed, not materialized — a whole-volume snapshot can be millions of entries.
                // Diffs each snapshot path against the ONE corresponding live path (CheckLiveness) rather
                // than a pre-built live set, so an incomplete enumeration can only under-report, never
                // fabricate a deletion (§ fix: the old HashSet-vs-IgnoreInaccessible false-positive).
                // Walk only --target's subtree, not the whole volume: on a real disk the time budget would
                // otherwise be spent in /System and never reach /Users, where the evidence is.
                var walkRoot = targetSubPath is null ? mountDir : Path.Combine(mountDir, targetSubPath);
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    targetSubPath is null
                        ? $"The whole snapshot is being searched because the target is the volume root. APFS FileVault snapshot mount-and-diff: scope — walking the entire snapshot ('{mountDir}'), since --target is the volume root. On a large volume the time budget may truncate before reaching user data; point --target at a narrower path to focus the search."
                        : $"APFS FileVault snapshot mount-and-diff: scope — walking only '{targetSubPath}' inside the snapshot (from --target '{context.TargetPath}'). Deleted files outside this subtree are not examined and are not reported either way.");

                var result = WalkAndDiffSnapshot(moduleId, mountDir, mountPoint, walkRoot, snapshotName, walkBudget, reportedPaths, ct);
                facts.AddRange(result.Facts);
                truncated = result.Truncated;
                if (result.Undeterminable > 0)
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{result.Undeterminable} live-path checks could not be decided. APFS FileVault snapshot mount-and-diff: snapshot '{snapshotName}' — {result.Undeterminable} live-path " +
                        "check(s) were undeterminable (permission/path-length/symlink-loop/IO ambiguity, not proven " +
                        "absence) and were skipped, not reported as deleted.");
                if (truncated)
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"A snapshot search stopped early at the time limit. APFS FileVault snapshot mount-and-diff: snapshot '{snapshotName}' walk truncated after " +
                        $"{walkBudget.TotalMinutes:0.0} min ({result.Examined} entries examined) — partial results kept " +
                        $"({facts.Count} found so far); more deleted files may exist beyond this point.");
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"A snapshot could not be searched and was skipped. APFS FileVault snapshot mount-and-diff: snapshot '{snapshotName}' walk/mount failed " +
                $"({ex.GetType().Name}: {ex.Message}) — skipped, not a crash.");
        }
        finally
        {
            // F5: never recursively unlink into a snapshot that might still be mounted. Only clean up
            // when we know mountDir is empty by construction — never mounted, or unmount succeeded.
            var umountOk = true;
            if (mounted)
            {
                var (uexit, _, uerr) = await SafeRunAsync(moduleId, context, "/sbin/umount", new[] { mountDir }, "Snapshot Unmount", CancellationToken.None);
                umountOk = uexit == 0;
                context.Footprint.Record(FootprintKind.TargetMount, moduleId,
                    umountOk
                        ? $"The snapshot was unmounted. APFS FileVault snapshot mount-and-diff: unmounted '{mountDir}' (snapshot '{snapshotName}') — mount-table entry gone; zero bytes written to target disk."
                        : $"The snapshot could not be unmounted. APFS FileVault snapshot mount-and-diff: umount of '{mountDir}' failed (exit {uexit}" +
                          (uerr.Length > 0 ? $", stderr: '{Truncate(uerr)}'" : "") + $") — '{mountDir}' is left " +
                          $"mounted on the target; ForenSight will not recursively delete a directory that may " +
                          $"still be a live mount. Operator recovery: run 'umount {mountDir}' (or 'diskutil " +
                          $"unmount force {mountDir}'), then remove the emptied directory.");
            }
            if (!mounted || umountOk)
                TryDeleteDir(mountDir);
        }
        return (facts, truncated);
    }

    private static string Truncate(string s) => s.Trim() is { Length: > 200 } t ? t[..200] + "…" : s.Trim();

    /// <summary>Explains a mount failure from what the OS ACTUALLY said, never asserting a cause stderr contradicts.</summary>
    internal static string ExplainMountFailure(string stderr)
    {
        if (stderr.Contains("not permitted", StringComparison.OrdinalIgnoreCase))
            return "the OS denied permission. On real hardware this is Full Disk Access not being granted to this " +
                   "process (SIP does not block this mount — verified). Grant Full Disk Access in System Settings > " +
                   "Privacy & Security to this binary, or to the terminal running it, then re-run. Fixable operator " +
                   "condition — this is not a 'no deleted files found' result.";
        if (stderr.Contains("busy", StringComparison.OrdinalIgnoreCase))
            return "the volume is already mounted/in use (Resource busy). This usually means the resolved volume is " +
                   "the live root rather than the data volume holding the target. Not a permissions problem and not " +
                   "a 'nothing was deleted' result.";
        if (stderr.Contains("No such file", StringComparison.OrdinalIgnoreCase) || stderr.Contains("not found", StringComparison.OrdinalIgnoreCase))
            return "the snapshot no longer exists — macOS purges local snapshots (typically ~24h, sooner under disk " +
                   "pressure) and one may have been purged between listing and mounting. No evidence conclusion follows.";
        return "cause not determinable from the OS error above. Candidates: Full Disk Access not granted, or the " +
               "snapshot was purged between listing and mounting. Stated as uncertain rather than guessed — this is " +
               "not a 'no deleted files found' result.";
    }

    // F5: non-recursive — the caller only ever calls this once mountDir is empty by construction
    // (never mounted, or successfully unmounted). A read-only forensic tool must never unlink() into
    // a snapshot that might still be live.
    private static void TryDeleteDir(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: false); } catch { /* best-effort */ }
    }

    // H1: only absolute, OS-canonical binary paths — never spawn an unqualified name.
    private static async Task<(int Exit, string StdOut, string StdErr)> SafeRunAsync(
        string moduleId, CollectionContext context, string fileName, string[] args, string subArtifact, CancellationToken ct)
    {
        if (!File.Exists(fileName))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: the macOS tool '{fileName}' was not found and was skipped. '{fileName}' not found at its expected absolute path.");
            return (1, "", "");
        }
        try
        {
            return await ProcessRunner.RunAsync(fileName, args, moduleId, subArtifact, context.Footprint, ct, TimeSpan.FromSeconds(30));
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or TimeoutException or InvalidOperationException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: a macOS tool could not be run and was skipped. '{fileName} {string.Join(' ', args)}' could not be run ({ex.GetType().Name}).");
            return (1, "", ex.Message);
        }
    }
}
