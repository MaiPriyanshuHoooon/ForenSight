using System.Buffers.Binary;
using ForenSight.Core;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Linux btrfs deleted-file recovery — third filesystem tier of the Gateway #11 amendment
/// (docs/gateways/deleted-file-recovery-xfs-btrfs-amendment.md), alongside the ext4/jbd2 and XFS-log
/// tiers. btrfs is copy-on-write: superseded metadata is never overwritten in place, so old tree
/// generations physically survive on disk until their space is reclaimed. Two routes exploit this:
///
///  1. Backup roots — the superblock's <c>super_roots[4]</c> point at up to 4 previous generations'
///     FS-tree roots directly (no root-tree walk needed for those). A file present in a backup
///     generation but absent from the CURRENT tree was deleted.
///  2. Orphaned-leaf scan — bounded scan of the metadata chunk for leaf headers no longer reachable
///     from the current tree (superseded by a later COW rewrite), same signal.
///
/// Real-host finding (see the amendment doc's btrfs section): on the seeded test volume route 1
/// contributed ZERO recoveries — all 4 backup slots already postdated the deletion commit — so route
/// 2 is not optional here, it is load-bearing. Both are implemented; both run every time.
///
/// btrfs is little-endian throughout (unlike XFS). Logical→physical translation goes through the
/// CURRENT chunk tree only (bootstrapped from the superblock's <c>sys_chunk_array</c>, then the full
/// chunk tree read through that bootstrap) — an EXTENT_DATA pointing at a chunk since reclaimed will
/// not resolve, and is disclosed as such rather than guessed at.
///
/// RUNTIME-GATED (Linux only) and ELEVATION-GATED (raw block-device access needs root), same posture
/// as <see cref="LinuxDeletedCollector"/> and <see cref="XfsDeletedCollector"/>; shares their
/// device-resolve/read/name/footprint helpers and <see cref="LinuxDeletedCollector.WalkJournalChain"/>
/// for path reconstruction (parameterized on root inode 256, btrfs's subvolume root directory).
///
/// ponytail scope (v1, disclosed): single-device volumes only (no RAID stripe-width math); reads only
/// the first stripe of a DUP/RAID1 chunk (a mirror, always valid on a healthy volume); does not walk
/// historical chunk-tree generations, so an extent pointing at a chunk already reclaimed since
/// deletion is reported as content-unresolvable rather than guessed at (see BIG-DELETED.bin in the
/// amendment doc — its old chunk was reclaimed and zeroed by the volume's discard=async mount option,
/// a real, verified ceiling, not a parser gap).
/// </summary>
internal static class BtrfsDeletedCollector
{
    private const string Sub = "Btrfs Backup Roots / Orphaned Leaves (Deleted)";
    private const int FactCap = 100_000;

    private const long SuperblockOffset = 0x10000;
    private const int SuperblockReadLen = 4096;
    private static readonly byte[] BtrfsMagic = "_BHRfS_M"u8.ToArray();

    private const int NodeHeaderSize = 101;   // csum(32)+fsid(16)+bytenr(8)+flags(8)+chunk_uuid(16)+generation(8)+owner(8)+nritems(4)+level(1)
    private const int LeafItemSize = 25;      // key(17: objectid8+type1+offset8) + item_offset(4) + item_size(4)
    private const int KeyPtrSize = 33;        // key(17) + blockptr(8) + generation(8)
    private const int ChunkStripeSize = 32;   // devid(8)+offset(8)+dev_uuid(16)
    private const int ChunkFixedSize = 48;    // length,owner,stripe_len,type(8 each)+io_align,io_width,sector_size(4 each)+num_stripes,sub_stripes(2 each)
    private const int RootItemBytenrOffset = 176; // inode(160)+generation(8)+root_dirid(8) — verified against a real host dump
    private const int RootItemLevelOffset = 238;  // verified against a real host dump

    private const ulong FirstFreeObjectId = 256;   // btrfs subvolume root directory — the WalkJournalChain root
    private const ulong FsTreeObjectId = 5;
    private const ulong ChunkTreeObjectId = 3;
    private const byte KeyTypeInodeItem = 1;
    private const byte KeyTypeInodeRef = 12;
    private const byte KeyTypeRootItem = 132;
    private const byte KeyTypeDirItem = 84;
    private const byte KeyTypeExtentData = 108;
    private const byte KeyTypeChunkItem = 228;
    private const uint FirstChunkTreeObjectId = 256;

    private const int MaxNodeCandidates = 2048;      // bound the orphaned-leaf scan (metadata chunk / nodesize)
    private const long MaxOrphanScanBytes = 512L * 1024 * 1024; // hostile/corrupt chunk length guard
    private const int MaxTreeWalkNodes = 20_000;      // bound a hostile/cyclic tree walk
    private const int MaxTreeDepth = 16;              // btrfs trees are shallow; this is generous
    private const int MaxChunkMapEntries = 4096;      // bound a hostile/corrupt chunk tree
    private const int MaxNameLen = 255;
    private const int MaxDirItemChainPerSlot = 64;    // hash-collision chain within one DIR_ITEM slot

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Linux)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "btrfs deleted-file recovery: skipped — not a Linux host. Empty result set, no error.");
            return Array.Empty<Fact>();
        }
        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "btrfs deleted-file recovery: skipped — raw block-device access needs root and this process " +
                "is unprivileged. Re-run elevated to recover deleted btrfs inodes. Only the trash tier ran.");
            return Array.Empty<Fact>();
        }

        var device = LinuxDeletedCollector.ResolveBlockDevice(context.TargetPath, out var fsType);
        if (device is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"btrfs recovery: could not resolve a block device for target '{context.TargetPath}'. Point " +
                "--target at the btrfs block device (e.g. /dev/sda1) or a path on a mounted btrfs volume. Skipped.");
            return Array.Empty<Fact>();
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"btrfs recovery: opening RAW block device '{device}' (read-only). Raw reads bypass the FS layer — " +
            "they do NOT update atime/mtime/ctime (satisfied). No write is ever issued to the device.");

        var facts = new List<Fact>();
        try
        {
            using var dev = new FileStream(device, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Recover(moduleId, dev, context, facts, fsType, ct);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"btrfs recovery: raw device read failed ({ex.GetType().Name}: {ex.Message}) — partial or empty " +
                "result. Other tiers unaffected.");
        }
        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    // ---- orchestration: superblock → chunk map → current tree → backup roots + orphaned leaves ----

    private static void Recover(string moduleId, Stream dev, CollectionContext context, List<Fact> facts, string? fsType, CancellationToken ct)
    {
        var sbBytes = LinuxDeletedCollector.ReadAt(dev, SuperblockOffset, SuperblockReadLen);
        var geo = sbBytes is null ? null : ParseSuperblock(sbBytes);
        if (geo is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, DescribeSuperblockFailure(sbBytes, fsType));
            return;
        }
        var g = geo.Value;

        // Bootstrap: SYSTEM chunks embedded in the superblock, just enough to read the chunk tree itself.
        var chunkMap = ParseSysChunkArray(g.SysChunkArray);
        int bootstrapEntries = chunkMap.Count;

        // Walk the CURRENT chunk tree (through the bootstrap map) to get the full SYSTEM+METADATA+DATA map.
        WalkTree(dev, chunkMap, g.ChunkRootLogical, g.ChunkRootLevel, ChunkTreeObjectId, g,
            onLeafItem: (key, data) =>
            {
                if (key.Type == KeyTypeChunkItem && key.Objectid == FirstChunkTreeObjectId && chunkMap.Count < MaxChunkMapEntries)
                {
                    var entry = ParseChunkItem(data, key.Offset);
                    if (entry is not null) chunkMap.Add(entry.Value);
                }
            });

        // Current FS_TREE root: walk the root (tree-of-trees), find FS_TREE_OBJECTID's ROOT_ITEM.
        (long Bytenr, int Level)? fsRoot = null;
        WalkTree(dev, chunkMap, g.RootLogical, g.RootLevel, 0 /* any owner — this is the root tree itself */, g,
            onLeafItem: (key, data) =>
            {
                if (key.Type == KeyTypeRootItem && key.Objectid == FsTreeObjectId && data.Length >= RootItemLevelOffset + 1)
                    fsRoot = (BinaryPrimitives.ReadInt64LittleEndian(data.Slice(RootItemBytenrOffset, 8)), data[RootItemLevelOffset]);
            });

        if (fsRoot is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "btrfs recovery: could not locate the current FS_TREE root via the root tree — superblock parsed " +
                "but the tree walk found no matching ROOT_ITEM. Skipped (capability limit, not a finding of " +
                "\"no deleted files\").");
            return;
        }

        var currentLive = new HashSet<ulong>();
        var childLinks = new Dictionary<long, (string Name, long? Parent)>();
        WalkTree(dev, chunkMap, fsRoot.Value.Bytenr, fsRoot.Value.Level, FsTreeObjectId, g,
            onLeafItem: (key, data) =>
            {
                if (key.Type == KeyTypeInodeItem) currentLive.Add(key.Objectid);
                else if (key.Type == KeyTypeInodeRef && IsWellFormedInodeRef(data, out var name))
                    childLinks[(long)key.Objectid] = (name!, (long)key.Offset);
            });

        var historical = new Dictionary<ulong, BtrfsHistoricalInode>();
        long structurallyInvalid = 0, stillLiveSkipped = 0;

        // ---- Route 1: backup superblock roots (up to 4 previous generations, direct fs_root pointers) ----
        int backupRootsWalked = 0, backupRootsSkippedNoFsRoot = 0;
        for (int i = 0; i < g.BackupRoots.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            var backup = g.BackupRoots[i];
            if (backup.FsRootBytenr == 0) { backupRootsSkippedNoFsRoot++; continue; }
            backupRootsWalked++;
            var source = $"btrfs backup superblock root #{i} (generation {backup.FsRootGeneration})";
            WalkTree(dev, chunkMap, backup.FsRootBytenr, backup.FsRootLevel, FsTreeObjectId, g,
                onLeafItem: (key, data) => HarvestItem(key, data, historical, childLinks, source, backup.FsRootGeneration,
                    g, ref structurallyInvalid));
        }

        // ---- Route 2: orphaned-leaf scan (COW leftovers no longer reachable from the current tree) ----
        int orphanLeavesFound = 0, orphanCandidatesScanned = 0;
        foreach (var chunk in chunkMap)
        {
            ct.ThrowIfCancellationRequested();
            if (chunk.Length <= 0 || chunk.Length > MaxOrphanScanBytes) continue; // hostile/corrupt chunk length
            long slots = Math.Min(chunk.Length / g.NodeSize, MaxNodeCandidates);
            for (long s = 0; s < slots; s++)
            {
                if (orphanCandidatesScanned++ >= MaxNodeCandidates * chunkMap.Count) break; // global bound
                long logical = chunk.LogicalStart + s * g.NodeSize;
                long physical = chunk.PhysicalStart + s * g.NodeSize;
                var node = LinuxDeletedCollector.ReadAt(dev, physical, g.NodeSize);
                if (node is null || node.Length < NodeHeaderSize) continue;
                if (!node.AsSpan(32, 16).SequenceEqual(g.Fsid)) continue; // wrong/garbage fsid — not our tree at all
                var hdr = ParseNodeHeader(node);
                if (hdr.Owner != FsTreeObjectId || hdr.Level != 0) continue; // only leaves of our FS tree
                if (hdr.Nritems == 0 || hdr.Nritems > (g.NodeSize - NodeHeaderSize) / LeafItemSize) continue; // implausible
                orphanLeavesFound++;
                var source = $"btrfs orphaned leaf scan (generation {hdr.Generation}, logical {logical})";
                ForEachLeafItem(node, hdr.Nritems, (key, data) =>
                    HarvestItem(key, data, historical, childLinks, source, hdr.Generation, g, ref structurallyInvalid));
            }
        }

        // Resolve each recovered extent's disk_bytenr through the CURRENT chunk map (never a guess —
        // a chunk reclaimed since deletion simply won't translate; see BIG-DELETED.bin in the amendment doc).
        foreach (var ino in historical.Keys.ToArray())
        {
            var h = historical[ino];
            if (h.Extent is { IsInline: false } ext)
            {
                var physOff = Translate(chunkMap, ext.DiskBytenr);
                historical[ino] = h with { Extent = ext with { PhysicalResolved = physOff is not null, PhysicalOffset = physOff } };
            }
        }

        // ---- Diff: present historically, absent from the current tree ⇒ deleted ----
        foreach (var ino in historical.Keys)
            if (currentLive.Contains(ino)) stillLiveSkipped++;

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"btrfs recovery: chunk map built from {bootstrapEntries} bootstrap (sys_chunk_array) entr" +
            (bootstrapEntries == 1 ? "y" : "ies") + $" + {chunkMap.Count - bootstrapEntries} from the current " +
            $"chunk tree ({chunkMap.Count} total). Route 1 (backup superblock roots): {backupRootsWalked} walked, " +
            $"{backupRootsSkippedNoFsRoot} slot(s) had no fs_root recorded (unused backup slot). Route 2 " +
            $"(orphaned-leaf scan): {orphanCandidatesScanned} candidate block(s) examined across the metadata " +
            $"chunk(s), {orphanLeavesFound} validated as a real btrfs FS-tree leaf (fsid match + owner=FS_TREE + " +
            $"level=0 + plausible item count) — the rest failed one of those checks and were silently skipped, " +
            "not reported (this is exactly the class of check that caught the ext4 tier's 0xFF-fill bug: a wrong " +
            "fsid or an implausible item count means garbage/unrelated bytes, not a leaf). Of " +
            $"{historical.Count} historically-present inode(s) found by either route, {stillLiveSkipped} still " +
            "exist in the CURRENT tree (same objectid reused or never actually removed) and were correctly NOT " +
            $"reported as deleted — reporting those would repeat the ext4 tier's inode-reuse path bug. " +
            $"{structurallyInvalid} candidate slot(s) matched the key/type shape but failed mode/size/timestamp/" +
            "name validation and were REJECTED, not reported.");

        int emitted = 0;
        foreach (var (ino, hist) in historical)
        {
            if (facts.Count >= FactCap) break;
            if (currentLive.Contains(ino)) continue; // still live — not a deletion
            emitted++;
            var (path, confidence, note) = ReconstructPath(ino, childLinks);
            childLinks.TryGetValue((long)ino, out var link);
            facts.Add(ToFact(moduleId, ino, hist, link.Name, path, confidence, note));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"btrfs recovery: {emitted} deleted inode(s) reported this run (capped at {FactCap}). Content " +
            "recovery is attempted per-extent by translating its disk_bytenr through the CURRENT chunk map only " +
            "— an extent whose chunk has since been reclaimed (btrfs frees empty block groups; a discard-enabled " +
            "mount TRIMs that space too) will not resolve and is disclosed as content-unresolvable rather than " +
            "guessed at. Inline (format-2-equivalent small-file) extents carry their content bytes directly in " +
            "the captured item and are disclosed as present, not extracted here — extraction is Gateway #12 " +
            "carving's job, not a collector's.");
    }

    private static void HarvestItem(BtrfsKey key, ReadOnlySpan<byte> data, Dictionary<ulong, BtrfsHistoricalInode> historical,
        Dictionary<long, (string Name, long? Parent)> childLinks, string source, long generation, BtrfsGeometry g,
        ref long structurallyInvalid)
    {
        if (key.Objectid < FirstFreeObjectId) return; // reserved/internal objectid — never a real user file

        if (key.Type == KeyTypeInodeItem)
        {
            var inode = ParseInodeItem(data);
            if (inode is null) return; // too short to even be a candidate — not counted, too weak a match
            if (!IsStructurallyLegal(inode.Value) || !IsPlausibleTime(inode.Value))
            {
                structurallyInvalid++;
                return;
            }
            if (!historical.TryGetValue(key.Objectid, out var existing) || generation > existing.Generation)
                historical[key.Objectid] = new BtrfsHistoricalInode(key.Objectid, inode.Value, generation, source, null);
        }
        else if (key.Type == KeyTypeInodeRef)
        {
            if (IsWellFormedInodeRef(data, out var name))
                childLinks.TryAdd((long)key.Objectid, (name!, (long)key.Offset));
        }
        else if (key.Type == KeyTypeExtentData)
        {
            var ext = ParseExtentData(data);
            if (ext is null) return;
            if (historical.TryGetValue(key.Objectid, out var existing))
                historical[key.Objectid] = existing with { Extent = ext };
            // If the INODE_ITEM for this objectid hasn't been seen yet (leaf ordering / different leaf), the
            // extent is dropped rather than fabricating a placeholder inode — INODE_ITEM is the anchor record.
        }
    }

    private static (string? Path, string Confidence, string? Note) ReconstructPath(ulong ino, Dictionary<long, (string Name, long? Parent)> childLinks)
    {
        if (!childLinks.TryGetValue((long)ino, out var link))
            return (null, "none", "no INODE_REF (name+parent) was recovered for this inode by either route");
        var chain = LinuxDeletedCollector.WalkJournalChain((long)FirstFreeObjectId, link.Parent ?? (long)FirstFreeObjectId,
            link.Name, dirParent: new Dictionary<long, long>(), childLinks);
        if (chain.Complete && LinuxDeletedCollector.HasImpossibleIntermediate("", chain.Parts))
            return (null, "rejected_impossible",
                "assembled path collides with a live filesystem entry that is not a directory where one was " +
                "required — structurally impossible (likely objectid reuse); not reported as a path");
        if (chain.Complete)
            return ("/" + string.Join('/', chain.Parts), "complete_journal",
                "source: btrfs INODE_REF parent chain to the subvolume root (objectid 256)");
        return ("/" + string.Join('/', chain.Parts), "partial",
            chain.Reason + " — live-filesystem cross-reference is not implemented for btrfs in this build");
    }

    private static Fact ToFact(string moduleId, ulong ino, BtrfsHistoricalInode hist, string? name, string? path, string pathConfidence, string? pathNote)
    {
        var core = hist.Inode;
        string? extentDesc = null;
        string recoverable = "false";
        string contentInline = "false";
        if (hist.Extent is BtrfsExtentData ext)
        {
            if (ext.IsInline)
            {
                contentInline = "true";
                recoverable = "true"; // content bytes travel with the item itself, no chunk translation needed
                extentDesc = $"inline, {ext.InlineBytes?.Length ?? 0} byte(s) captured";
            }
            else
            {
                // disk_bytenr is a LOGICAL address; publish the chunk-translated physical one too, or an
                // examiner following it reads zeros.
                extentDesc = $"disk_bytenr {ext.DiskBytenr} (logical) x{ext.DiskNumBytes}"
                    + (ext.PhysicalOffset is long ph ? $", physical offset {ph}" : ", physical UNRESOLVED")
                    + $" (file offset {ext.FileOffset}, {ext.NumBytes} bytes)";
                recoverable = ext.PhysicalResolved ? "true" : "false";
            }
        }
        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["objectid"] = ino.ToString(),
                ["file_name"] = name ?? (path is null ? null : path[(path.LastIndexOf('/') + 1)..]),
                ["full_path"] = path,
                ["path_confidence"] = pathConfidence,
                ["path_note"] = pathNote,
                ["is_directory"] = core.IsDirectory.ToString().ToLowerInvariant(),
                ["mode_octal"] = Convert.ToString(core.Mode, 8),
                ["size_bytes"] = core.Size.ToString(),
                ["links_count"] = core.Nlink.ToString(),
                ["modified_utc"] = UnixIsoNs(core.MtimeSec, core.MtimeNsec),
                ["accessed_utc"] = UnixIsoNs(core.AtimeSec, core.AtimeNsec),
                ["changed_utc_deletion_proxy"] = UnixIsoNs(core.CtimeSec, core.CtimeNsec),
                ["extent"] = extentDesc,
                ["recoverable"] = recoverable,
                ["content_inline_present"] = contentInline,
                ["recovered_generation"] = hist.Generation.ToString(),
                ["source"] = hist.Source,
            });
    }

    // ---- pure parsers (no I/O — the tested core) ------------------------------------------------

    internal readonly record struct BtrfsBackupRoot(long FsRootBytenr, long FsRootGeneration, int FsRootLevel);

    internal readonly record struct BtrfsGeometry(
        int NodeSize, int SectorSize, byte[] Fsid, long ChunkRootLogical, int ChunkRootLevel,
        long RootLogical, int RootLevel, byte[] SysChunkArray, BtrfsBackupRoot[] BackupRoots, long TotalBytes);

    /// <summary>Parse the btrfs superblock (device offset 0x10000, little-endian throughout). Returns
    /// null only if the magic is wrong or the geometry fails a bounds check — never throws on a
    /// hostile/corrupt buffer.</summary>
    internal static BtrfsGeometry? ParseSuperblock(ReadOnlySpan<byte> sb)
    {
        if (sb.Length < 0xDCB || !sb.Slice(0x40, 8).SequenceEqual(BtrfsMagic))
            return null;

        int nodeSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(sb.Slice(0x94, 4));
        int sectorSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(sb.Slice(0x90, 4));
        if (nodeSize < 4096 || nodeSize > 65536 || (nodeSize & (nodeSize - 1)) != 0)
            return null; // legal btrfs nodesize is a power of two, 4 KiB..64 KiB
        if (sectorSize < 512 || sectorSize > 65536 || (sectorSize & (sectorSize - 1)) != 0)
            return null;

        uint sysArraySize = BinaryPrimitives.ReadUInt32LittleEndian(sb.Slice(0xA0, 4));
        if (sysArraySize == 0 || sysArraySize > 2048)
            return null; // BTRFS_SYSTEM_CHUNK_ARRAY_SIZE ceiling — a hostile/corrupt claim is rejected

        var backups = new BtrfsBackupRoot[4];
        const int backupBase = 0xB2B, entrySize = 168;
        for (int i = 0; i < 4; i++)
        {
            int off = backupBase + i * entrySize;
            long fsRoot = BinaryPrimitives.ReadInt64LittleEndian(sb.Slice(off + 48, 8));
            long fsRootGen = BinaryPrimitives.ReadInt64LittleEndian(sb.Slice(off + 56, 8));
            byte fsRootLevel = sb[off + 155];
            backups[i] = new BtrfsBackupRoot(fsRoot, fsRootGen, fsRootLevel);
        }

        return new BtrfsGeometry(
            NodeSize: nodeSize, SectorSize: sectorSize, Fsid: sb.Slice(0x20, 16).ToArray(),
            ChunkRootLogical: BinaryPrimitives.ReadInt64LittleEndian(sb.Slice(0x58, 8)), ChunkRootLevel: sb[0xC7],
            RootLogical: BinaryPrimitives.ReadInt64LittleEndian(sb.Slice(0x50, 8)), RootLevel: sb[0xC6],
            SysChunkArray: sb.Slice(0x32B, (int)sysArraySize).ToArray(), BackupRoots: backups,
            TotalBytes: BinaryPrimitives.ReadInt64LittleEndian(sb.Slice(0x70, 8)));
    }

    internal static string DescribeSuperblockFailure(byte[]? sb, string? fsType)
    {
        var fsNote = fsType is null
            ? "filesystem type could not be determined (raw device target, or no matching /proc/self/mountinfo entry)"
            : $"detected filesystem type is '{fsType}'";
        var reason = sb is not null && sb.Length >= 0x48 && sb.AsSpan(0x40, 8).SequenceEqual(BtrfsMagic)
            ? "a btrfs superblock magic is present but its geometry failed validation (corrupt or hostile superblock)"
            : "no btrfs superblock found (bad magic at offset 0x10000)";
        return $"btrfs recovery: {reason} — {fsNote}. The btrfs backup-root/orphaned-leaf recovery tier covers " +
            "btrfs only; this is a capability limit of this build, not a finding of \"no deleted files\" on this volume. Skipped.";
    }

    internal readonly record struct ChunkMapEntry(long LogicalStart, long Length, long PhysicalStart);

    /// <summary>Parse the superblock's sys_chunk_array: a packed sequence of (disk_key(17) +
    /// btrfs_chunk(48 + num_stripes*32)) entries, just enough SYSTEM-chunk mappings to read the real
    /// chunk tree. Never throws on a truncated/hostile array — stops cleanly at the first entry that
    /// doesn't fit.</summary>
    internal static List<ChunkMapEntry> ParseSysChunkArray(ReadOnlySpan<byte> array)
    {
        var result = new List<ChunkMapEntry>();
        int pos = 0;
        while (pos + 17 + ChunkFixedSize <= array.Length && result.Count < MaxChunkMapEntries)
        {
            byte keyType = array[pos + 8];
            ulong keyOffset = BinaryPrimitives.ReadUInt64LittleEndian(array.Slice(pos + 9, 8));
            if (keyType != KeyTypeChunkItem) break; // sys_chunk_array holds only CHUNK_ITEM entries — anything else is corrupt
            var chunkBytes = array.Slice(pos + 17);
            var entry = ParseChunkItem(chunkBytes, keyOffset);
            if (entry is null) break;
            result.Add(entry.Value);
            int numStripes = BinaryPrimitives.ReadUInt16LittleEndian(array.Slice(pos + 17 + 44, 2));
            pos += 17 + ChunkFixedSize + numStripes * ChunkStripeSize;
        }
        return result;
    }

    /// <summary>Parse one btrfs_chunk (length/owner/stripe_len/type/io_*/num_stripes + stripe array).
    /// Only the first stripe is used for translation — a valid physical location on a healthy volume
    /// whether the chunk is single, DUP, or a mirrored profile (RAID0/5/6 striping across MULTIPLE
    /// devices is out of scope for this single-device-target build, disclosed as a v1 ceiling).</summary>
    internal static ChunkMapEntry? ParseChunkItem(ReadOnlySpan<byte> b, ulong logicalStart)
    {
        if (b.Length < ChunkFixedSize) return null;
        long length = BinaryPrimitives.ReadInt64LittleEndian(b);
        int numStripes = BinaryPrimitives.ReadUInt16LittleEndian(b.Slice(44, 2));
        if (length <= 0 || numStripes <= 0 || numStripes > 16) return null; // implausible — reject rather than trust
        if (ChunkFixedSize + numStripes * ChunkStripeSize > b.Length) return null;
        long physical = BinaryPrimitives.ReadInt64LittleEndian(b.Slice(ChunkFixedSize + 8, 8));
        return new ChunkMapEntry((long)logicalStart, length, physical);
    }

    /// <summary>Translate a logical bytenr to a physical device offset via the (possibly partial) chunk
    /// map. Returns null — never a guess — when no chunk covers the address (the extent's chunk may
    /// have since been reclaimed; see the amendment doc's BIG-DELETED.bin finding).</summary>
    internal static long? Translate(IReadOnlyList<ChunkMapEntry> map, long logical)
    {
        foreach (var e in map)
            if (logical >= e.LogicalStart && logical < e.LogicalStart + e.Length)
                return e.PhysicalStart + (logical - e.LogicalStart);
        return null;
    }

    internal readonly record struct BtrfsKey(ulong Objectid, byte Type, ulong Offset);

    // Action<> rejects a ref struct type argument; a declared delegate accepts one.
    private delegate void LeafItemHandler(BtrfsKey key, ReadOnlySpan<byte> data);

    private readonly record struct NodeHeader(long Generation, ulong Owner, uint Nritems, byte Level);

    private static NodeHeader ParseNodeHeader(ReadOnlySpan<byte> node) => new(
        BinaryPrimitives.ReadInt64LittleEndian(node.Slice(80, 8)),
        BinaryPrimitives.ReadUInt64LittleEndian(node.Slice(88, 8)),
        BinaryPrimitives.ReadUInt32LittleEndian(node.Slice(96, 4)),
        node[100]);

    private static void ForEachLeafItem(byte[] node, uint nritems, LeafItemHandler onItem)
    {
        int pos = NodeHeaderSize;
        for (uint i = 0; i < nritems; i++)
        {
            if (pos + LeafItemSize > node.Length) break;
            ulong objectid = BinaryPrimitives.ReadUInt64LittleEndian(node.AsSpan(pos, 8));
            byte type = node[pos + 8];
            ulong offset = BinaryPrimitives.ReadUInt64LittleEndian(node.AsSpan(pos + 9, 8));
            uint itemOff = BinaryPrimitives.ReadUInt32LittleEndian(node.AsSpan(pos + 17, 4));
            uint itemSize = BinaryPrimitives.ReadUInt32LittleEndian(node.AsSpan(pos + 21, 4));
            pos += LeafItemSize;
            long dataStart = (long)NodeHeaderSize + itemOff;
            if (itemSize == 0 || dataStart < 0 || dataStart + itemSize > node.Length) continue; // bounds-check before slicing
            onItem(new BtrfsKey(objectid, type, offset), node.AsSpan((int)dataStart, (int)itemSize));
        }
    }

    // Walks a btrfs tree from a translated root bytenr, calling onLeafItem per leaf item.
    // expectedOwner 0 means "don't check"; node-count and depth caps bound a hostile/cyclic tree.
    private static void WalkTree(Stream dev, IReadOnlyList<ChunkMapEntry> chunkMap, long rootBytenr, int rootLevel,
        ulong expectedOwner, BtrfsGeometry g, LeafItemHandler onLeafItem)
    {
        var stack = new Stack<(long Bytenr, int Depth)>();
        stack.Push((rootBytenr, 0));
        int visited = 0;
        while (stack.Count > 0 && visited < MaxTreeWalkNodes)
        {
            var (bytenr, depth) = stack.Pop();
            if (depth > MaxTreeDepth) continue;
            var phys = Translate(chunkMap, bytenr);
            if (phys is null) continue; // unmapped — cannot follow, not a guess
            var node = LinuxDeletedCollector.ReadAt(dev, phys.Value, g.NodeSize);
            if (node is null || node.Length < NodeHeaderSize) continue;
            if (!node.AsSpan(32, 16).SequenceEqual(g.Fsid)) continue; // wrong fsid — never trust
            visited++;
            var hdr = ParseNodeHeader(node);
            if (expectedOwner != 0 && hdr.Owner != expectedOwner) continue;
            if (hdr.Level == 0)
            {
                if (hdr.Nritems > (g.NodeSize - NodeHeaderSize) / LeafItemSize) continue; // implausible
                ForEachLeafItem(node, hdr.Nritems, onLeafItem);
            }
            else
            {
                int maxPtrs = (g.NodeSize - NodeHeaderSize) / KeyPtrSize;
                if (hdr.Nritems > maxPtrs) continue;
                int pos = NodeHeaderSize;
                for (uint i = 0; i < hdr.Nritems && pos + KeyPtrSize <= node.Length; i++, pos += KeyPtrSize)
                    stack.Push((BinaryPrimitives.ReadInt64LittleEndian(node.AsSpan(pos + 17, 8)), depth + 1));
            }
        }
    }

    internal readonly record struct BtrfsInodeItem(
        long Generation, ulong Size, uint Nlink, uint Mode,
        long AtimeSec, uint AtimeNsec, long CtimeSec, uint CtimeNsec, long MtimeSec, uint MtimeNsec)
    {
        public bool IsDirectory => (Mode & 0xF000) == 0x4000;
    }

    /// <summary>Parse a btrfs_inode_item (160 bytes). Offsets verified against a real host dump (see
    /// the amendment doc): generation@0, size@16, nlink@40(u32, NOT u64), uid@44, gid@48, mode@52(u32),
    /// atime@112/ctime@124/mtime@136 as {sec:i64, nsec:u32}.</summary>
    internal static BtrfsInodeItem? ParseInodeItem(ReadOnlySpan<byte> b)
    {
        if (b.Length < 160) return null;
        return new BtrfsInodeItem(
            Generation: BinaryPrimitives.ReadInt64LittleEndian(b),
            Size: BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(16, 8)),
            Nlink: BinaryPrimitives.ReadUInt32LittleEndian(b.Slice(40, 4)),
            Mode: BinaryPrimitives.ReadUInt32LittleEndian(b.Slice(52, 4)),
            AtimeSec: BinaryPrimitives.ReadInt64LittleEndian(b.Slice(112, 8)),
            AtimeNsec: BinaryPrimitives.ReadUInt32LittleEndian(b.Slice(120, 4)),
            CtimeSec: BinaryPrimitives.ReadInt64LittleEndian(b.Slice(124, 8)),
            CtimeNsec: BinaryPrimitives.ReadUInt32LittleEndian(b.Slice(132, 4)),
            MtimeSec: BinaryPrimitives.ReadInt64LittleEndian(b.Slice(136, 8)),
            MtimeNsec: BinaryPrimitives.ReadUInt32LittleEndian(b.Slice(144, 4)));
    }

    /// <summary>legal POSIX type, non-negative/plausible size, nlink&gt;=1 (btrfs removes rather than
    /// zeroes a deleted inode's item, so a captured historical copy with nlink==0 is garbage, not a real
    /// pre-deletion snapshot — unlike the ext4/XFS journaled-in-place signal).</summary>
    private static bool IsStructurallyLegal(BtrfsInodeItem core) =>
        LinuxDeletedCollector.IsValidFileType((ushort)core.Mode)
        && core.Nlink is >= 1 and <= 64_000
        && core.Size <= 64L * 1024 * 1024 * 1024 * 1024; // 64 TiB ceiling — a fabricated/fill size would dwarf this

    private static bool IsPlausibleTime(BtrfsInodeItem core) =>
        IsPlausibleYear(core.AtimeSec) && IsPlausibleYear(core.CtimeSec) && IsPlausibleYear(core.MtimeSec);

    private static bool IsPlausibleYear(long unixSeconds)
    {
        if (unixSeconds == 0) return true; // btrfs legitimately leaves atime at 0 on some inodes — not itself a red flag
        try { return DateTimeOffset.FromUnixTimeSeconds(unixSeconds).Year is >= 1990 and <= 2100; }
        catch (ArgumentOutOfRangeException) { return false; }
    }

    /// <summary>btrfs_inode_ref: index(8) + name_len(2) + name. The key's own offset field IS the
    /// parent objectid — no separate parent lookup needed, unlike ext4/XFS.</summary>
    private static bool IsWellFormedInodeRef(ReadOnlySpan<byte> b, out string? name)
    {
        name = null;
        if (b.Length < 10) return false;
        int nameLen = BinaryPrimitives.ReadUInt16LittleEndian(b.Slice(8, 2));
        if (nameLen == 0 || nameLen > MaxNameLen || 10 + nameLen > b.Length) return false;
        var candidate = System.Text.Encoding.UTF8.GetString(b.Slice(10, nameLen));
        if (!LinuxDeletedCollector.IsPlausibleName(candidate)) return false;
        name = candidate;
        return true;
    }

    internal readonly record struct BtrfsExtentData(
        bool IsInline, long DiskBytenr, long DiskNumBytes, long FileOffset, long NumBytes,
        byte[]? InlineBytes, bool PhysicalResolved, long? PhysicalOffset = null);

    /// <summary>btrfs_file_extent_item: generation(8)+ram_bytes(8)+compression(1)+encryption(1)+
    /// other_encoding(2)+type(1)=21 fixed. type 0 = inline (content follows directly, subject to
    /// compression); type 1/2 = regular/prealloc, followed by disk_bytenr/disk_num_bytes/offset/
    /// num_bytes (8 each = 32 more, 53 total). Verified byte-for-byte against a real deleted file's
    /// extent (disk_bytenr resolved through the current chunk map to the file's actual surviving
    /// content — see the amendment doc).</summary>
    internal static BtrfsExtentData? ParseExtentData(ReadOnlySpan<byte> b)
    {
        if (b.Length < 21) return null;
        byte compression = b[16];
        byte type = b[20];
        if (type == 0) // inline
        {
            var inline = compression == 0 ? b[21..].ToArray() : null; // compressed inline content is disclosed, not decoded (v1 ceiling)
            return new BtrfsExtentData(true, 0, 0, 0, b.Length - 21, inline, PhysicalResolved: false);
        }
        if (type is not (1 or 2) || b.Length < 53) return null;
        long diskBytenr = BinaryPrimitives.ReadInt64LittleEndian(b.Slice(21, 8));
        long diskNumBytes = BinaryPrimitives.ReadInt64LittleEndian(b.Slice(29, 8));
        long fileOffset = BinaryPrimitives.ReadInt64LittleEndian(b.Slice(37, 8));
        long numBytes = BinaryPrimitives.ReadInt64LittleEndian(b.Slice(45, 8));
        if (diskNumBytes < 0 || numBytes < 0 || diskBytenr < 0) return null; // a hole extent has disk_bytenr==0, still non-negative
        return new BtrfsExtentData(false, diskBytenr, diskNumBytes, fileOffset, numBytes, null, PhysicalResolved: false);
    }

    private static string? UnixIsoNs(long sec, uint nsec)
    {
        if (sec == 0) return null;
        try { return DateTimeOffset.FromUnixTimeSeconds(sec).UtcDateTime.AddTicks(nsec / 100).ToString("O"); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    internal sealed record BtrfsHistoricalInode(ulong Objectid, BtrfsInodeItem Inode, long Generation, string Source, BtrfsExtentData? Extent);
}
