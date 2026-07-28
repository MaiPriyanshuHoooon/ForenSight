using System.Buffers.Binary;
using ForenSight.Core;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// macOS APFS deleted-file recovery — the macOS metadata tier of Deleted-File Recovery
/// (docs/gateways/deleted-file-recovery.md §6 Amendment, Option B). APFS is copy-on-write with
/// aggressive TRIM, so classic undelete fails: the recovery path that actually works is <b>snapshots</b>
/// (read-only prior volume states). This collector reads the raw device, walks the APFS container →
/// container object-map → volume superblock, and surfaces the volume's recovery surface (identity,
/// file/dir counts, and how many snapshots exist — each a recoverable prior state).
///
/// HONESTY CEILING (disclosed, not faked): on a <b>FileVault</b>-locked volume the metadata itself is
/// encrypted — neither snapshot walk nor carving can read it without the key, so the module says so.
/// This is the §4 honest-disclosure pillar applied to capability, not just footprint.
///
/// RUNTIME-GATED (macOS only) + ELEVATION-GATED (raw device access needs root). Raw reads don't mutate
/// atime (§3). Pure parsers (<see cref="ParseContainerSuperblock"/>, <see cref="ParseVolumeSuperblock"/>,
/// <see cref="ParseBTreeLeafEntries"/>, <see cref="ParseSnapMetadata"/>) are unit-tested against synthetic
/// APFS bytes; the device traversal is macOS-only and best-effort (no safe raw-read of the live encrypted
/// system disk on the dev host).
///
/// ponytail scope (this round): container → container-omap → volume superblock resolution + volume/snapshot
/// SUMMARY. Deferred (disclosed): per-file snapshot-vs-live B-tree diff to list individual deleted files
/// (needs the volume-omap layer + FS-tree walk, best verified against a synthetic `hdiutil` APFS image),
/// HFS+ Catalog B-tree, Fletcher-64 validation.
/// </summary>
internal static class MacDeletedCollector
{
    private const string SubVolume = "APFS Volume (Recovery Surface)";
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

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "APFS deleted-file recovery: skipped — not a macOS host. Empty result set, no error.");
            return Array.Empty<Fact>();
        }
        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "APFS deleted-file recovery: skipped — raw device access needs root and this process is " +
                "unprivileged. Re-run elevated to read the APFS container. Only the trash tier ran.");
            return Array.Empty<Fact>();
        }

        var device = ResolveDevice(context.TargetPath);
        if (device is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS recovery: could not resolve a device for target '{context.TargetPath}'. Point --target at " +
                "the APFS container device (e.g. /dev/disk1) or a raw image. Skipped.");
            return Array.Empty<Fact>();
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"APFS recovery: opening RAW device '{device}' (read-only). Raw reads bypass the FS layer — no " +
            "atime/mtime/ctime mutation (§3). No write is ever issued.");
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "APFS recovery CEILING (disclosed, not faked): if this volume is FileVault-encrypted, its metadata " +
            "is unreadable without the key — recovery returns nothing rather than pretending. APFS deleted-file " +
            "recovery is snapshot-based; this round surfaces the volume's snapshots (recoverable prior states). " +
            "Per-file snapshot-vs-live diff is the next round.");

        var facts = new List<Fact>();
        try
        {
            using var dev = new FileStream(device, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            SurfaceRecoveryState(moduleId, dev, context, facts);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS recovery: raw device read failed ({ex.GetType().Name}: {ex.Message}) — likely FileVault " +
                "encryption or a non-APFS device. Other tiers unaffected.");
        }
        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    // ---- orchestration: container → container-omap → volume superblock summary -------------------

    private static void SurfaceRecoveryState(string moduleId, Stream dev, CollectionContext context, List<Fact> facts)
    {
        var block0 = ReadAt(dev, 0, 4096);
        var nx = block0 is null ? null : ParseContainerSuperblock(block0);
        if (nx is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "APFS recovery: no NXSB container superblock at offset 0 (FileVault-encrypted, or the device " +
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
                "APFS recovery: container parsed but the volume superblock was not resolvable (multi-level " +
                "container omap, or FileVault-encrypted) — emitting container-level facts only.");
            facts.Add(new Fact(moduleId, SubVolume, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["container"] = "APFS", ["block_size"] = c.BlockSize.ToString(), ["next_xid"] = c.NextXid.ToString(),
                    ["note"] = "Volume superblock not resolvable in this pass (see footprint).",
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
                $"APFS recovery: volume '{v.Name}' has no enumerable snapshots (none taken, purged, or a " +
                "multi-level snapshot tree) — no snapshot-diff recovery surface. Carving (Gateway #12, Lab) is " +
                "the metadata-free fallback. Live-tree walk saw " + live.Count + " path(s).");
        }
        int deletedCount = 0;
        foreach (var (_, sblockOid, sname) in snaps)
        {
            long apsbBlk = ResolveViaOmap(dev, c.OmapOid, sblockOid, c.BlockSize);
            var sApsb = apsbBlk == 0 ? null : ReadBlockBytes(dev, apsbBlk, c.BlockSize);
            var sv = sApsb is null ? null : ParseVolumeSuperblock(sApsb);
            if (sv is null) continue;
            foreach (var (path, f) in WalkVolumeFiles(dev, sv.Value.VolOmapOid, sv.Value.RootTreeOid, c.BlockSize))
                if (path != "/" && !f.IsDir && !live.ContainsKey(path))
                {
                    facts.Add(DeletedFileFact(moduleId, sname, f));
                    deletedCount++;
                }
        }
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"APFS recovery: {snaps.Count} snapshot(s), {deletedCount} deleted file(s) recovered by snapshot-vs-live " +
            "diff. NOTE (disclosed): the FS/omap B-tree walk resolves single-LEAF trees (validated against a real " +
            "hdiutil APFS image); multi-LEVEL B-tree descent for large volumes is the next refinement — a large " +
            "volume may under-report until then.");
    }

    // ---- APFS traversal (device I/O; leaf-level validated against a real image) ------------------

    internal sealed record FsFile(long Inode, string Path, string? Name, ushort Mode, long Create,
        long Mod, long Change, long Access, List<(long Phys, long Len)> Extents, bool IsDir);

    /// <summary>Resolve a virtual object id to its physical block via an object map: read the omap object
    /// → its B-tree root (fixed-KV) → find the (oid) key → return omap_val.paddr. Single-leaf omap (the
    /// validated case); a multi-level omap returns 0 (disclosed).</summary>
    private static long ResolveViaOmap(Stream dev, long omapObjOid, long targetOid, int bs)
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
            var path = BuildPath(inode, childInfo);
            files[path] = new FsFile(inode, path, ci.Name, m.Mode, m.Cr, m.Mo, m.Ch, m.Ac,
                ex ?? new(), (m.Mode & 0xF000) == 0x4000);
        }
        return files;
    }

    private static string BuildPath(long inode, Dictionary<long, (long Parent, string Name)> childInfo)
    {
        if (inode == ApfsRootDirInode) return "/";
        var parts = new List<string>();
        long cur = inode;
        for (int guard = 0; guard < 256 && childInfo.TryGetValue(cur, out var ci); guard++)
        {
            parts.Add(ci.Name);
            cur = ci.Parent;
            if (cur == ApfsRootDirInode) break;
        }
        parts.Reverse();
        return "/" + string.Join("/", parts);
    }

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
            if ((int)((hdr >> 60) & 0xF) != JTypeSnapMetadata || val.Length < 0x2E) continue;
            long xid = (long)(hdr & 0x0FFFFFFFFFFFFFFF);
            long sblock = (long)BinaryPrimitives.ReadUInt64LittleEndian(val.AsSpan(8)); // sblock_oid
            int nl = BinaryPrimitives.ReadUInt16LittleEndian(val.AsSpan(0x2C));
            string name = 0x2E + nl <= val.Length
                ? System.Text.Encoding.UTF8.GetString(val, 0x2E, nl).TrimEnd('\0')
                : $"snap-{xid}";
            res.Add((xid, sblock, name));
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

    private static string? ApfsIso(long nanos) =>
        nanos <= 0 ? null : DateTimeOffset.FromUnixTimeMilliseconds(nanos / 1_000_000).UtcDateTime.ToString("O");

    // ---- pure parsers (no I/O — the tested core) ------------------------------------------------

    internal readonly record struct ObjPhys(ushort Type, uint Subtype, long Oid, long Xid);

    /// <summary>Parse the 32-byte obj_phys header every APFS object starts with.</summary>
    internal static ObjPhys ParseObjPhys(ReadOnlySpan<byte> b) => new(
        Type: (ushort)(BinaryPrimitives.ReadUInt32LittleEndian(b[0x18..]) & 0xFFFF),
        Subtype: BinaryPrimitives.ReadUInt32LittleEndian(b[0x1C..]),
        Oid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x08..]),
        Xid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x10..]));

    internal readonly record struct ContainerSuperblock(int BlockSize, long OmapOid, long FsOid0, long NextXid);

    /// <summary>Parse the APFS container superblock (nx_superblock_t). Returns null if the magic is wrong.</summary>
    internal static ContainerSuperblock? ParseContainerSuperblock(ReadOnlySpan<byte> b)
    {
        if (b.Length < 0xC0 || BinaryPrimitives.ReadUInt32LittleEndian(b[0x20..]) != NxsbMagic)
            return null;
        int blockSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(b[0x24..]);
        if (blockSize is < 512 or > (1 << 20))
            return null;
        return new ContainerSuperblock(
            BlockSize: blockSize,
            OmapOid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0xA0..]),   // nx_omap_oid
            FsOid0: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0xB8..]),    // nx_fs_oid[0]
            NextXid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x60..]));  // nx_next_xid
    }

    internal readonly record struct VolumeSuperblock(
        string Name, long NumFiles, long NumDirectories, long NumSnapshots,
        long SnapMetaTreeOid, long RootTreeOid, long VolOmapOid);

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
            VolOmapOid: (long)BinaryPrimitives.ReadUInt64LittleEndian(b[0x80..]));     // apfs_omap_oid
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

    /// <summary>Parse a j_snap_metadata_val → (snapshot name, create time, change time). The value layout:
    /// extentref_tree_oid(8) sblock_oid(8) create_time(8) change_time(8) inum(8) extentref_tree_type(4)
    /// flags(4) name_len(2) name[]. Times are APFS nanoseconds since the Unix epoch.</summary>
    internal static (string Name, DateTimeOffset Create, DateTimeOffset Change)? ParseSnapMetadata(ReadOnlySpan<byte> val)
    {
        if (val.Length < 0x2E)
            return null;
        long createNs = (long)BinaryPrimitives.ReadUInt64LittleEndian(val[0x10..]);
        long changeNs = (long)BinaryPrimitives.ReadUInt64LittleEndian(val[0x18..]);
        int nameLen = BinaryPrimitives.ReadUInt16LittleEndian(val[0x2C..]);
        if (nameLen <= 0 || 0x2E + nameLen > val.Length)
            return null;
        var name = System.Text.Encoding.UTF8.GetString(val.Slice(0x2E, nameLen)).TrimEnd('\0');
        return (name, FromApfsNanos(createNs), FromApfsNanos(changeNs));
    }

    private static DateTimeOffset FromApfsNanos(long ns) =>
        DateTimeOffset.FromUnixTimeMilliseconds(ns / 1_000_000);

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

    private static string? ResolveDevice(string target) =>
        target.StartsWith("/dev/", StringComparison.Ordinal) || File.Exists(target) ? target : null;
}
