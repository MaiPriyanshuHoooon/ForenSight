using System.Buffers.Binary;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// macOS APFS deleted-file recovery (docs/gateways/deleted-file-recovery.md §6, plus the FileVault
/// amendment in docs/gateways/deleted-file-recovery-filevault-amendment.md). Raw tier: reads the raw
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

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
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

        var resolved = await ResolveTargetAsync(moduleId, context, ct);
        if (resolved is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS recovery: could not resolve a device for target '{context.TargetPath}'. Point --target at " +
                "the APFS container device (e.g. /dev/disk1), a raw image, or a mounted volume/mountpoint " +
                "(resolved via 'diskutil info'). Skipped.");
            return Array.Empty<Fact>();
        }
        var device = resolved.Value.RawDevice;

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"APFS recovery: opening RAW device '{device}' (read-only). Raw reads bypass the FS layer — no " +
            "atime/mtime/ctime mutation. No write is ever issued.");
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "APFS recovery CEILING (disclosed, not faked): if this volume is FileVault-encrypted, its metadata " +
            "is unreadable without the key — recovery returns nothing rather than pretending. APFS deleted-file " +
            "recovery is snapshot-based; this round surfaces the volume's snapshots (recoverable prior states).");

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
                "APFS FileVault snapshot mount-and-diff: NOT run — --recover-filevault-snapshots was not set.");
            return facts;
        }

        var rawRecovered = rawFacts.Count(f => f.SubArtifact == "APFS Snapshot (Deleted)");
        if (rawRecovered > 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS FileVault snapshot mount-and-diff: SKIPPED — the raw tier already recovered " +
                $"{rawRecovered} deleted file(s) with zero target-state mutation (LOCKED ordering: mount only " +
                "when the cheaper raw path finds nothing).");
            return facts;
        }

        if (resolved.MountPoint is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "APFS FileVault snapshot mount-and-diff: SKIPPED — no live mount point is known for this target " +
                "(a raw device/image path, not a folder/mountpoint), so there is nothing to mount a snapshot of.");
            return facts;
        }

        var locked = await IsVolumeLockedAsync(moduleId, context, resolved.VolumeName, ct);
        if (locked == true)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS FileVault snapshot mount-and-diff: SKIPPED — volume '{resolved.VolumeName ?? resolved.MountPoint}' " +
                "is FileVault LOCKED. Cannot recover without the key.");
            return facts;
        }

        var snapshots = await ListLocalSnapshotsAsync(moduleId, context, resolved.MountPoint, ct);
        if (snapshots.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS FileVault snapshot mount-and-diff: volume '{resolved.VolumeName ?? resolved.MountPoint}' is " +
                "unlocked but has NO local Time Machine snapshots — no mount-and-diff recovery surface.");
            return facts;
        }

        // Settled on real hardware (§11 amendment): SIP does NOT block this mount, but Full Disk
        // Access DOES — without it the mount fails EPERM even as root with SIP on. Probe cheaply
        // (never blocks a mount that would work) so an absent-FDA run gets an actionable message
        // instead of a bare post-hoc mount failure.
        if (ProbeFullDiskAccess() == false)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "APFS FileVault snapshot mount-and-diff: SKIPPED — Full Disk Access is NOT granted to this " +
                "process. Snapshot mounting REQUIRES it (verified on real hardware: without it the mount " +
                "fails EPERM even as root with SIP on). This is a FIXABLE OPERATOR CONDITION, not a 'no " +
                "evidence found' result: grant Full Disk Access in System Settings > Privacy & Security > " +
                "Full Disk Access to this binary (or to the terminal running it, since a terminal-launched " +
                "process inherits the terminal's grant), then re-run.");
            return facts;
        }

        foreach (var snap in snapshots)
        {
            ct.ThrowIfCancellationRequested();
            facts.AddRange(await MountOneSnapshotAndDiffAsync(moduleId, context, resolved.MountPoint, resolved.TargetSubPath, snap, ct));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"APFS FileVault snapshot mount-and-diff: unlocked, ran against {snapshots.Count} local snapshot(s) of " +
            $"'{resolved.VolumeName ?? resolved.MountPoint}' — {facts.Count} deleted file(s) recovered (genuine " +
            "plaintext, read through the OS's own already-unwrapped decryption path).");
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
                "multi-level snapshot tree) — no snapshot-diff recovery surface. Carving (Lab) is " +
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

    // ---- §5 (Q1): folder/mountpoint → device resolve via `diskutil info` -------------------------

    /// <summary>Raw container device for the existing raw tier, plus (if resolved via a folder target)
    /// the live mount point + volume name the mount tier needs.</summary>
    /// <param name="TargetSubPath">--target's path relative to MountPoint, or null when --target IS the volume root.</param>
    internal readonly record struct ResolvedTarget(string RawDevice, string? MountPoint, string? VolumeName, string? TargetSubPath = null);

    /// <summary>--target relative to the volume mount point, or null for the volume root itself. Scopes the
    /// snapshot walk so the time budget is spent where the investigator pointed, not on /System.</summary>
    internal static string? RelativeTargetSubPath(string mountPoint, string fullTarget)
    {
        var rel = Path.GetRelativePath(mountPoint, fullTarget);
        if (rel is not ("." or "") && !rel.StartsWith("..", StringComparison.Ordinal) && !Path.IsPathRooted(rel))
            return rel;
        // macOS firmlink: /Users/x is PHYSICALLY <DataMount>/Users/x (same inode) but is presented under
        // the System volume's /, so GetRelativePath escapes with "..". Map by stripping the leading slash.
        var firmlinked = fullTarget.TrimStart('/');
        return firmlinked.Length > 0 && Directory.Exists(Path.Combine(mountPoint, firmlinked)) ? firmlinked : null;
    }

    internal static async Task<ResolvedTarget?> ResolveTargetAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var target = context.TargetPath;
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
        if (dev.StartsWith("disk", StringComparison.Ordinal) && dev.All(c => char.IsLetterOrDigit(c)))
        {
            var (dexit, dout, _) = await SafeRunAsync(moduleId, context, "/usr/sbin/diskutil",
                new[] { "info", "/dev/" + dev }, "APFS Folder Resolve", ct);
            if (dexit == 0 && ParseDiskutilInfo(dout) is { ContainerRef: { Length: > 0 } cref, MountPoint: { Length: > 0 } mp } di)
            {
                var sub = RelativeTargetSubPath(mp, full);
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"APFS recovery: target '{context.TargetPath}' resolved via 'stat -f %Sd' → /dev/{dev} → container " +
                    $"/dev/{cref}, volume '{di.VolumeName}' mounted at '{mp}'" +
                    (sub is null ? " (target IS the volume root)." : $", target subtree '{sub}'."));
                return new ResolvedTarget($"/dev/{cref}", mp, di.VolumeName, sub);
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
                if (info.ContainerRef is { Length: > 0 } containerRef)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"APFS recovery: folder target '{context.TargetPath}' resolved via 'diskutil info {candidate}' " +
                        $"→ container /dev/{containerRef}" + (info.MountPoint is null ? "" : $", mount point '{info.MountPoint}'") + ".");
                    var mount = info.MountPoint ?? candidate;
                    return new ResolvedTarget($"/dev/{containerRef}", mount, info.VolumeName,
                        RelativeTargetSubPath(mount, Path.GetFullPath(target)));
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
    internal readonly record struct DiskutilInfoResult(string? ContainerRef, string? VolumeName, string? MountPoint);

    internal static DiskutilInfoResult ParseDiskutilInfo(string output)
    {
        string? containerRef = null, partOfWhole = null, volumeName = null, mountPoint = null;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (TryDiskutilField(line, "APFS Container Reference", out var acr)) containerRef = acr;
            else if (TryDiskutilField(line, "APFS Container", out var ac)) containerRef = ac;
            else if (TryDiskutilField(line, "Part of Whole", out var pw)) partOfWhole = pw;
            else if (TryDiskutilField(line, "Volume Name", out var vn)) volumeName = vn;
            else if (TryDiskutilField(line, "Mount Point", out var mp) && !mp.Equals("Not Mounted", StringComparison.OrdinalIgnoreCase))
                mountPoint = mp;
        }
        return new DiskutilInfoResult(containerRef ?? partOfWhole, volumeName, mountPoint);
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
        const string tccDb = "/Library/Application Support/com.apple.TCC/TCC.db";
        try
        {
            using var fs = new FileStream(tccDb, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Span<byte> buf = stackalloc byte[16];
            fs.Read(buf);
            return true;
        }
        catch (UnauthorizedAccessException) { return false; }
        catch (Exception) { return null; } // inconclusive — proceed and let the mount attempt decide
    }

    /// <summary>A path still existing live (as EITHER a file or a directory) means it was not
    /// deleted — checked directly rather than inferred from a materialized live-tree set, so a
    /// TCC/permission-blocked live subtree (silently skipped by <see cref="Directory.EnumerateFileSystemEntries"/>'s
    /// default IgnoreInaccessible) can never be misread as "absent" and fabricate a deletion.</summary>
    internal static bool StillLive(string livePath) => File.Exists(livePath) || Directory.Exists(livePath);

    // internal (not private): lets the mount-fails-cleanup-still-runs forensic-integrity test call
    // this directly, since the elevation gate at the top of CollectAsync makes it unreachable via
    // the public entry point on any unelevated test host.
    internal static async Task<List<Fact>> MountOneSnapshotAndDiffAsync(
        string moduleId, CollectionContext context, string mountPoint, string? targetSubPath, string snapshotName, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var mountDir = Path.Combine(context.OutputDirectory, ".forensight-snapshot-mount-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(mountDir);
        var mounted = false;

        try
        {
            var (exit, _, stderr) = await SafeRunAsync(moduleId, context, "/sbin/mount_apfs",
                new[] { "-o", "ro,nobrowse", "-s", snapshotName, mountPoint, mountDir }, "Snapshot Mount", ct);
            if (exit != 0)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"APFS FileVault snapshot mount-and-diff: mount of snapshot '{snapshotName}' FAILED (exit {exit}" +
                    (stderr.Length > 0 ? $", stderr: '{Truncate(stderr)}'" : "") + ") — " + ExplainMountFailure(stderr));
                return facts;
            }
            mounted = true;
            context.Footprint.Record(FootprintKind.TargetMount, moduleId,
                $"APFS FileVault snapshot mount-and-diff: MOUNTED snapshot '{snapshotName}' of '{mountPoint}' READ-ONLY " +
                $"at '{mountDir}' (mount_apfs -o ro,nobrowse -s). Transient, in-kernel mount-table entry only — zero " +
                "bytes written to the target's persistent disk; unmounted before this module returns. Read-only is " +
                "KERNEL-ENFORCED (verified on real hardware: a write attempt returns EROFS), not merely this code's " +
                "discipline — a defect here physically cannot modify the snapshot.");

            // Streamed, not materialized — a whole-volume snapshot can be millions of entries.
            // Diffs each snapshot path against the ONE corresponding live path (StillLive) rather
            // than a pre-built live set, so an incomplete enumeration can only under-report, never
            // fabricate a deletion (§ fix: the old HashSet-vs-IgnoreInaccessible false-positive).
            // Walk only --target's subtree, not the whole volume: on a real disk the time budget would
            // otherwise be spent in /System and never reach /Users, where the evidence is.
            var walkRoot = targetSubPath is null ? mountDir : Path.Combine(mountDir, targetSubPath);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                targetSubPath is null
                    ? $"APFS FileVault snapshot mount-and-diff: SCOPE — walking the ENTIRE snapshot ('{mountDir}'), because --target is the volume root. On a large volume the time budget may truncate before reaching user data; point --target at a narrower path to focus the search."
                    : $"APFS FileVault snapshot mount-and-diff: SCOPE — walking ONLY '{targetSubPath}' inside the snapshot (from --target '{context.TargetPath}'). Deleted files OUTSIDE this subtree are NOT examined and are not reported either way.");

            var sw = System.Diagnostics.Stopwatch.StartNew();
            long examined = 0;
            var truncated = false;
            foreach (var snapPath in Directory.EnumerateFileSystemEntries(walkRoot, "*", SearchOption.AllDirectories))
            {
                ct.ThrowIfCancellationRequested();
                if (sw.Elapsed > SnapshotWalkBudget)
                {
                    truncated = true;
                    break;
                }
                examined++;
                if (Directory.Exists(snapPath))
                    continue;
                var relative = Path.GetRelativePath(mountDir, snapPath);
                var livePath = Path.Combine(mountPoint, relative);
                if (StillLive(livePath))
                    continue;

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
            if (truncated)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"APFS FileVault snapshot mount-and-diff: snapshot '{snapshotName}' walk TRUNCATED after " +
                    $"{SnapshotWalkBudget.TotalMinutes:0} min ({examined} entries examined) — PARTIAL results kept " +
                    $"({facts.Count} found so far); more deleted files may exist beyond this point.");
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"APFS FileVault snapshot mount-and-diff: snapshot '{snapshotName}' walk/mount failed " +
                $"({ex.GetType().Name}: {ex.Message}) — skipped, not a crash.");
        }
        finally
        {
            if (mounted)
            {
                var (uexit, _, uerr) = await SafeRunAsync(moduleId, context, "/sbin/umount", new[] { mountDir }, "Snapshot Unmount", CancellationToken.None);
                context.Footprint.Record(FootprintKind.TargetMount, moduleId,
                    uexit == 0
                        ? $"APFS FileVault snapshot mount-and-diff: UNMOUNTED '{mountDir}' (snapshot '{snapshotName}') — mount-table entry gone; zero bytes written to target disk."
                        : $"APFS FileVault snapshot mount-and-diff: umount of '{mountDir}' FAILED (exit {uexit}" +
                          (uerr.Length > 0 ? $", stderr: '{Truncate(uerr)}'" : "") + ") — best-effort cleanup only.");
            }
            TryDeleteDir(mountDir);
        }
        return facts;
    }

    private static string Truncate(string s) => s.Trim() is { Length: > 200 } t ? t[..200] + "…" : s.Trim();

    /// <summary>Explains a mount failure from what the OS ACTUALLY said, never asserting a cause stderr contradicts.</summary>
    internal static string ExplainMountFailure(string stderr)
    {
        if (stderr.Contains("not permitted", StringComparison.OrdinalIgnoreCase))
            return "the OS denied permission. On real hardware this is Full Disk Access not being granted to this " +
                   "process (SIP does NOT block this mount — verified). Grant Full Disk Access in System Settings > " +
                   "Privacy & Security to this binary, or to the terminal running it, then re-run. FIXABLE OPERATOR " +
                   "CONDITION — this is NOT a 'no deleted files found' result.";
        if (stderr.Contains("busy", StringComparison.OrdinalIgnoreCase))
            return "the volume is already mounted/in use (Resource busy). This usually means the resolved volume is " +
                   "the live root rather than the data volume holding the target. NOT a permissions problem and NOT " +
                   "a 'nothing was deleted' result.";
        if (stderr.Contains("No such file", StringComparison.OrdinalIgnoreCase) || stderr.Contains("not found", StringComparison.OrdinalIgnoreCase))
            return "the snapshot no longer exists — macOS purges local snapshots (typically ~24h, sooner under disk " +
                   "pressure) and one may have been purged between listing and mounting. No evidence conclusion follows.";
        return "cause not determinable from the OS error above. Candidates: Full Disk Access not granted, or the " +
               "snapshot was purged between listing and mounting. Stated as uncertain rather than guessed — this is " +
               "NOT a 'no deleted files found' result.";
    }

    private static void TryDeleteDir(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); } catch { /* best-effort */ }
    }

    // H1: only absolute, OS-canonical binary paths — never spawn an unqualified name.
    private static async Task<(int Exit, string StdOut, string StdErr)> SafeRunAsync(
        string moduleId, CollectionContext context, string fileName, string[] args, string subArtifact, CancellationToken ct)
    {
        if (!File.Exists(fileName))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: '{fileName}' not found at its expected absolute path — skipped.");
            return (1, "", "");
        }
        try
        {
            return await ProcessRunner.RunAsync(fileName, args, moduleId, subArtifact, context.Footprint, ct, TimeSpan.FromSeconds(30));
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or TimeoutException or InvalidOperationException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: '{fileName} {string.Join(' ', args)}' could not be run ({ex.GetType().Name}) — skipped.");
            return (1, "", ex.Message);
        }
    }
}
