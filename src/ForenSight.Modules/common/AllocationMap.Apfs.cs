using System.Buffers.Binary;
using ForenSight.Modules.Crossplatform;

namespace ForenSight.Modules.Common;

/// <summary>
/// APFS container free-space map (Gateway #12 Option D — docs/decisions/unallocated-carving.md names the
/// space-manager map explicitly).
///
/// Reads the checkpoint descriptor ring for the highest-xid valid container superblock, its checkpoint
/// map(s) (→ every ephemeral object's current physical location), the space manager's chunk bitmaps AND
/// free queue (§4.4 — the free queue holds blocks freed within the last few transactions, which is
/// exactly the newest deleted evidence; the bitmap alone would miss it), unions the two, and fails OPEN
/// — never partial (§1.6) — the instant any structure disagrees with its own recorded counts. Every
/// offset below was verified against a real <c>hdiutil</c> APFS container (§4.0).
/// </summary>
internal static partial class AllocationMap
{
    // Space-manager free-queue indices (spaceman_phys_t.sm_fq[]) — SFQ_IP is the space manager's own
    // internal-pool bookkeeping churn and is deliberately NOT unioned (§4.4); SFQ_TIER2 is Fusion-only
    // and unreachable here because a Fusion container already refuses at A6.
    private const int ApfsFreeQueueMain = 1;
    private const int ApfsFreeQueueMaxDepth = 8;
    private static readonly int[] ApfsBlockSizes = { 4096, 8192, 16384, 32768, 65536 };

    private static FreeSpace Apfs(Stream s, long volumeOffset, long volumeLength, byte[] boot)
    {
        // A15: an APFS VOLUME node carries APSB at the exact struct location a container's NXSB would
        // occupy. Checked on the 512-byte probe alone, before anything else, so it never gets misread
        // against the (unrelated) bytes at the block-size offset below.
        if (boot.AsSpan(0x20, 4).SequenceEqual("APSB"u8))
            return FreeSpace.Unrecognised(
                "APFS: this is an APFS volume node (APSB at the container-superblock location), not the " +
                "container; free space exists only at container level. Re-run against the container " +
                "device (e.g. /dev/rdiskN, not /dev/rdiskNsM) to use the allocation map.");

        // One reason string per code (A1/A2/A5/A8/A13), called from every site that reason applies —
        // was duplicated verbatim at each site before, which is exactly how two copies drift apart.
        string A1(int blockSize) =>
            $"APFS: the container superblock at block 0 fails its Fletcher-64 checksum or carries an unsupported block size ({blockSize})";
        string A2(string area) =>
            $"APFS: the checkpoint {area} area is non-contiguous (B-tree-mapped), which this reader does not follow";
        string A8(long cibIndex) =>
            $"APFS: chunk-info/address block {cibIndex} is damaged (bad checksum, wrong type, out-of-order index, or a chunk outside the container)";
        string A9(long actualFree, long expectedFree) =>
            $"APFS: the chunk bitmaps count {actualFree:N0} free blocks but the space manager records {expectedFree:N0} — the bitmap cannot be trusted";
        string A13(long blockCount) =>
            $"APFS: the container declares {blockCount:N0} blocks but the surface ends first — a truncated image";
        string Fusion() =>
            "APFS: Fusion container — free space spans a second (tier-2) device that is not on this surface; a one-device map would under-report free space";

        // boot is only the first 512 bytes — enough to read the preliminary block size, but the
        // Fletcher-64 checksum covers the WHOLE block, so block 0 is re-read in full before anything
        // else in it is trusted.
        int bsGuess = (int)BinaryPrimitives.ReadUInt32LittleEndian(boot.AsSpan(0x24));
        if (Array.IndexOf(ApfsBlockSizes, bsGuess) < 0)
            return FreeSpace.Unrecognised(A1(bsGuess));
        int bs = bsGuess;

        var nx0Bytes = ReadExact(s, volumeOffset, bs);
        var nx0 = nx0Bytes is null || !ChecksumValid(nx0Bytes) ? null : MacDeletedCollector.ParseContainerSuperblock(nx0Bytes);
        if (nx0 is null)
            return FreeSpace.Unrecognised(A1(bs));
        var nx = nx0.Value;

        // nx.BlockCount * bs as a product can overflow a hostile u64 block count long before the
        // comparison ever runs; dividing volumeLength instead never can.
        if (nx.BlockCount <= 0 || nx.BlockCount > volumeLength / bs)
            return FreeSpace.Unrecognised(A13(nx.BlockCount));

        if ((nx.XpDescBlocks & 0x8000_0000) != 0) return FreeSpace.Unrecognised(A2("descriptor"));
        if ((nx.XpDataBlocks & 0x8000_0000) != 0) return FreeSpace.Unrecognised(A2("data"));
        long descBlocks = nx.XpDescBlocks, dataBlocks = nx.XpDataBlocks;
        // A ring cannot legitimately be larger than the container itself — without this, a hostile
        // (but otherwise valid-checksum) block 0 could declare a multi-billion-block ring and turn the
        // scan below into an unbounded loop of failed reads, which is a hang, not a crash, and just as
        // real a denial of service on an on-scene tool. Distinct wording from A13 above: this is an
        // implausible RING SIZE, not evidence the image itself was cut short.
        if (descBlocks <= 0 || descBlocks > nx.BlockCount || dataBlocks <= 0 || dataBlocks > nx.BlockCount)
            return FreeSpace.Unrecognised(
                $"APFS: the checkpoint descriptor/data ring size ({nx.XpDescBlocks:N0}/{nx.XpDataBlocks:N0} " +
                $"blocks) is not plausible for a {nx.BlockCount:N0}-block container");

        // "best" = the highest-xid valid container superblock anywhere in the descriptor ring — NOT
        // necessarily block 0, which may be a stale copy on a live/mounted container. Ordered by
        // obj_phys.Xid (the object's own transaction id), not the parsed struct's nx_next_xid field.
        MacDeletedCollector.ContainerSuperblock? best = null;
        long bestXid = -1;
        for (long i = 0; i < descBlocks; i++)
        {
            var blk = ReadExact(s, volumeOffset + (nx.XpDescBase + i) * bs, bs);
            if (blk is null || !ChecksumValid(blk)) continue;
            var op = MacDeletedCollector.ParseObjPhys(blk);
            if (op.Type != 1 || !blk.AsSpan(0x20, 4).SequenceEqual("NXSB"u8)) continue;
            if (op.Xid <= bestXid) continue;
            var parsed = MacDeletedCollector.ParseContainerSuperblock(blk);
            if (parsed is null) continue;
            bestXid = op.Xid;
            best = parsed;
        }
        if (best is null)
            return FreeSpace.Unrecognised(
                "APFS: no checkpoint superblock in the descriptor area carries a valid checksum — no consistent checkpoint to read the space manager from"); // A3
        var chk = best.Value;
        string A5() =>
            $"APFS: the space manager (ephemeral oid {chk.SpacemanOid}) is not in the checkpoint map, or fails its checksum";

        // Computed as soon as chk is known and threaded into EVERY refusal from here on: the encryption
        // state is a fact about the container, known independently of whether the free-space map itself
        // goes on to succeed, and CarvingModule discloses it in both full-surface and free-only scope —
        // losing it on a refusal used to silently drop the one disclosure that matters most on a carve
        // that falls back to the full surface of an encrypted container.
        var caveat = ApfsEncryptionCaveat(s, volumeOffset, volumeLength, bs, chk, out var onlySystemReadable);

        if ((chk.IncompatFeatures & 0x100) != 0)
            return FreeSpace.Unrecognised(Fusion(), caveat);

        // Checkpoint map(s): the run of (xp_desc_len - 1) blocks immediately preceding "best" in the
        // ring, wrapping. Each maps ephemeral oid -> current (paddr, size); the space manager and the
        // free queue's tree nodes are both ephemeral and resolved through this map, never through the
        // volume object map.
        var eph = new Dictionary<long, (long Paddr, long Size)>();
        long cpmCount = chk.XpDescLen - 1;
        bool cpmOk = cpmCount > 0;
        for (long k = 0; cpmOk && k < cpmCount; k++)
        {
            long idx = ((chk.XpDescIndex + k) % descBlocks + descBlocks) % descBlocks;
            var blk = ReadExact(s, volumeOffset + (nx.XpDescBase + idx) * bs, bs);
            uint rawType = blk is null ? 0 : BinaryPrimitives.ReadUInt32LittleEndian(blk.AsSpan(0x18));
            if (blk is null || !ChecksumValid(blk) || rawType != 0x4000000C) { cpmOk = false; break; }

            uint cpmFlags = BinaryPrimitives.ReadUInt32LittleEndian(blk.AsSpan(0x20));
            uint mapCount = BinaryPrimitives.ReadUInt32LittleEndian(blk.AsSpan(0x24));
            if (mapCount > 100_000 || 0x28 + (long)mapCount * 40 > bs) { cpmOk = false; break; }
            for (int m = 0; m < mapCount; m++)
            {
                int e = 0x28 + m * 40;
                long oid = (long)BinaryPrimitives.ReadUInt64LittleEndian(blk.AsSpan(e + 24));
                long paddr = (long)BinaryPrimitives.ReadUInt64LittleEndian(blk.AsSpan(e + 32));
                long size = BinaryPrimitives.ReadUInt32LittleEndian(blk.AsSpan(e + 8));
                eph[oid] = (paddr, size);
            }
            if (k == cpmCount - 1 && (cpmFlags & 0x1) == 0) { cpmOk = false; break; } // CHECKPOINT_MAP_LAST
        }
        if (!cpmOk)
            return FreeSpace.Unrecognised(
                $"APFS: the checkpoint map for xid {bestXid} is damaged (bad checksum, wrong type, or no CHECKPOINT_MAP_LAST block)", caveat); // A4

        // Space manager: resolved through the checkpoint map (ephemeral), and may itself span more than
        // one block, WRAPPING inside the checkpoint data ring rather than reading straight past its end.
        if (!eph.TryGetValue(chk.SpacemanOid, out var smLoc))
            return FreeSpace.Unrecognised(A5(), caveat);
        var sm = ReadEphemeral(s, volumeOffset, bs, smLoc.Paddr, smLoc.Size, nx.XpDataBase, dataBlocks);
        if (sm is null || !ChecksumValid(sm) || BinaryPrimitives.ReadUInt32LittleEndian(sm.AsSpan(0x18)) != 0x80000005)
            return FreeSpace.Unrecognised(A5(), caveat);

        int smBlockSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(sm.AsSpan(0x20));
        long blocksPerChunk = BinaryPrimitives.ReadUInt32LittleEndian(sm.AsSpan(0x24));
        if (smBlockSize != bs || blocksPerChunk != bs * 8L)
            return FreeSpace.Unrecognised(
                $"APFS: the space manager's geometry disagrees with the container (block size {smBlockSize} vs {bs}, or {blocksPerChunk} blocks per chunk)", caveat); // A7

        var dev0 = ParseSmDev(sm, 0x30);
        var dev1 = ParseSmDev(sm, 0x30 + 48);
        if (dev1.BlockCount > 0)
            return FreeSpace.Unrecognised(Fusion(), caveat);

        // Chunk-info addresses: either inline in the space manager, or indirected through one or more
        // CABs when there are too many to fit inline. Both CIBs and CABs are PHYSICAL objects (fixed
        // absolute addresses) — unlike the space manager itself, neither goes through the ephemeral map.
        var cibAddrs = new List<long>();
        bool cibAddrsOk = true;
        if (dev0.CabCount == 0)
        {
            for (int i = 0; i < dev0.CibCount && cibAddrsOk; i++)
            {
                long off = dev0.AddrOffset + i * 8L;
                if (off < 0 || off + 8 > sm.Length) { cibAddrsOk = false; break; }
                cibAddrs.Add((long)BinaryPrimitives.ReadUInt64LittleEndian(sm.AsSpan((int)off)));
            }
        }
        else
        {
            for (int c = 0; c < dev0.CabCount && cibAddrsOk; c++)
            {
                long off = dev0.AddrOffset + c * 8L;
                if (off < 0 || off + 8 > sm.Length) { cibAddrsOk = false; break; }
                long cabAddr = (long)BinaryPrimitives.ReadUInt64LittleEndian(sm.AsSpan((int)off));
                var cab = ReadExact(s, volumeOffset + cabAddr * bs, bs);
                uint cabType = cab is null ? 0 : BinaryPrimitives.ReadUInt32LittleEndian(cab.AsSpan(0x18));
                if (cab is null || !ChecksumValid(cab) || cabType != 0x40000006 ||
                    BinaryPrimitives.ReadUInt32LittleEndian(cab.AsSpan(0x20)) != c)
                {
                    cibAddrsOk = false; break;
                }
                uint cabCibCount = BinaryPrimitives.ReadUInt32LittleEndian(cab.AsSpan(0x24));
                if (cabCibCount > 100_000 || 0x28 + (long)cabCibCount * 8 > bs) { cibAddrsOk = false; break; }
                for (int j = 0; j < cabCibCount; j++)
                    cibAddrs.Add((long)BinaryPrimitives.ReadUInt64LittleEndian(cab.AsSpan(0x28 + j * 8)));
            }
        }
        if (!cibAddrsOk)
            return FreeSpace.Unrecognised(A8(0), caveat);

        var builder = new FreeRunBuilder();
        long bitmapFree = 0;
        for (int i = 0; i < cibAddrs.Count; i++)
        {
            var cib = ReadExact(s, volumeOffset + cibAddrs[i] * bs, bs);
            uint cibType = cib is null ? 0 : BinaryPrimitives.ReadUInt32LittleEndian(cib.AsSpan(0x18));
            if (cib is null || !ChecksumValid(cib) || cibType != 0x40000007 ||
                BinaryPrimitives.ReadUInt32LittleEndian(cib.AsSpan(0x20)) != i)
                return FreeSpace.Unrecognised(A8(i), caveat);

            uint chunkCount = BinaryPrimitives.ReadUInt32LittleEndian(cib.AsSpan(0x24));
            if (chunkCount > 100_000 || 0x28 + (long)chunkCount * 32 > bs)
                return FreeSpace.Unrecognised(A8(i), caveat);

            for (int c = 0; c < chunkCount; c++)
            {
                int e = 0x28 + c * 32;
                long addr = (long)BinaryPrimitives.ReadUInt64LittleEndian(cib.AsSpan(e + 8));
                long blockCount = BinaryPrimitives.ReadUInt32LittleEndian(cib.AsSpan(e + 16)) & 0xFFFFF;
                long freeCount = BinaryPrimitives.ReadUInt32LittleEndian(cib.AsSpan(e + 20)) & 0xFFFFF;
                long bitmapAddr = (long)BinaryPrimitives.ReadUInt64LittleEndian(cib.AsSpan(e + 24));
                // addr + blockCount can overflow a hostile u64-derived long before the comparison ever
                // runs (N1, security audit 2026-09-29); addr > nx.BlockCount - blockCount cannot.
                if (addr < 0 || blockCount <= 0 || addr > nx.BlockCount - blockCount)
                    return FreeSpace.Unrecognised(A8(i), caveat);

                if (bitmapAddr == 0)
                {
                    if (freeCount != blockCount)
                        return FreeSpace.Unrecognised($"APFS: chunk at block {addr} has no bitmap but is not recorded as wholly free", caveat); // A10
                    builder.Add(volumeOffset + addr * bs, blockCount * bs);
                    bitmapFree += blockCount;
                    continue;
                }

                var bitmap = ReadExact(s, volumeOffset + bitmapAddr * bs, bs);
                if (bitmap is null)
                    return FreeSpace.Unrecognised(
                        $"APFS: the bitmap for the chunk at block {addr} (bitmap block {bitmapAddr}) could not be read in full", caveat);
                long zeros = 0;
                BitRuns(bitmap, addr, blockCount, (u, len) =>
                {
                    builder.Add(volumeOffset + u * bs, len * bs);
                    zeros += len;
                });
                if (zeros != freeCount)
                    return FreeSpace.Unrecognised(A9(zeros, freeCount), caveat);
                bitmapFree += zeros;
            }
        }
        if (bitmapFree != dev0.FreeCount)
            return FreeSpace.Unrecognised(A9(bitmapFree, dev0.FreeCount), caveat);

        // Free queue (§4.4): blocks freed within the last few transactions, not yet folded into the
        // bitmap — kept only so an older checkpoint stays mountable after a crash. Excluding it would
        // systematically miss the newest deletions, which is exactly the evidence a triage tool most
        // wants. Unioned, never Add()ed — the tree walk does not guarantee ascending paddr order.
        long sfqBase = 0xC8 + ApfsFreeQueueMain * 40;
        long sfqCount = (long)BinaryPrimitives.ReadUInt64LittleEndian(sm.AsSpan((int)sfqBase));
        long sfqTreeOid = (long)BinaryPrimitives.ReadUInt64LittleEndian(sm.AsSpan((int)sfqBase + 8));
        var fqRuns = new List<(long Paddr, long Length)>();
        long walked = 0;
        var fqVisited = new HashSet<long>();
        bool fqOk = sfqCount == 0 ||
                    (sfqTreeOid != 0 && WalkFreeQueueNode(s, volumeOffset, bs, eph, sfqTreeOid, 0, fqRuns, ref walked,
                        nx.BlockCount, fqVisited, sfqCount, dataBlocks));
        if (!fqOk || walked != sfqCount)
            return FreeSpace.Unrecognised(
                $"APFS: the space-manager free queue could not be walked in full ({walked:N0} of {sfqCount:N0} blocks) — " +
                "either it is damaged, or a crafted/cyclic node graph forced an early stop before it could be trusted", caveat); // A12
        builder.Union(fqRuns.Select(r => (volumeOffset + r.Paddr * bs, r.Length * bs)));

        // N2: container slack. A container smaller than its partition/surface (e.g. a container that
        // does not fill the last partition, or a hostile-but-valid nx.BlockCount well under volumeLength)
        // leaves the tail PAST the container's own declared end unscanned by everything above — same
        // failure shape as ext4/NTFS volume slack (AllocationMap.Ext4.cs), and the same fix: add it as
        // free, over-inclusion never omission, appended last since Finish() sorts regardless of order.
        long containerEnd = volumeOffset + nx.BlockCount * bs;
        long containerSlackBytes = volumeOffset + volumeLength - containerEnd;
        if (containerSlackBytes > 0)
            builder.Add(containerEnd, containerSlackBytes);

        var extents = builder.Finish();
        if (builder.Overflowed)
            return FreeSpace.Unrecognised($"APFS: over {MaxExtents:N0} free extents — too fragmented to map", caveat); // A14
        if (extents.Count == 0)
            return FreeSpace.Unrecognised("APFS: the container reports no free blocks at all", caveat); // A14

        // The derived map must not claim any of the container's own fixed metadata as free — block 0,
        // the checkpoint rings, or the internal pool. A hit here means the map contradicts the container
        // it was read from, which is worse than not having one.
        long ipBlockCount = (long)BinaryPrimitives.ReadUInt64LittleEndian(sm.AsSpan(0x98));
        long ipBase = (long)BinaryPrimitives.ReadUInt64LittleEndian(sm.AsSpan(0xB0));
        var forbidden = new List<(long StartBlock, long BlockCount)> { (0, 1), (nx.XpDescBase, descBlocks), (nx.XpDataBase, dataBlocks) };
        if (ipBlockCount > 0) forbidden.Add((ipBase, ipBlockCount));
        foreach (var (off, len) in extents)
            foreach (var (fStart, fCount) in forbidden)
            {
                long fA = volumeOffset + fStart * bs, fB = volumeOffset + (fStart + fCount) * bs;
                if (off < fB && fA < off + len)
                    return FreeSpace.Unrecognised(
                        "APFS: the derived free map overlaps the container's own fixed metadata (block 0, checkpoint areas or internal pool) — the map contradicts the container", caveat); // A11
            }

        var label = $"APFS container (block {bs:N0} B, checkpoint xid {bestXid}; {bitmapFree:N0} free " +
                    $"block(s) from the space-manager bitmap + {walked:N0} recently-freed block{(walked == 1 ? "" : "s")} from the free queue)" +
                    (containerSlackBytes > 0
                        ? $" + {containerSlackBytes:N0} byte{(containerSlackBytes == 1 ? "" : "s")} of container slack past the container's own declared end " +
                          "(the container is smaller than its partition/surface — over-inclusion, never omission)"
                        : "");
        return new FreeSpace(true, label, extents, bs, caveat, onlySystemReadable);
    }

    /// <summary>§4.5 (encryption) + §4.6 (snapshots): both are additive statements about the surface, never
    /// a refusal, so this always returns — null only when there is nothing worth telling the operator
    /// (every volume unencrypted, no snapshots). No keylocker check — declined, see plan §4.5.</summary>
    private static string? ApfsEncryptionCaveat(
        Stream s, long volumeOffset, long volumeLength, int bs, MacDeletedCollector.ContainerSuperblock nx, out bool onlySystemReadable)
    {
        var dev = new SplicedStream(s, (volumeOffset, volumeLength));
        var encryptedNames = new List<string>();
        var plainNames = new List<string>();
        int unresolved = 0;
        long totalSnapshots = 0;
        var userReadable = false;

        foreach (var fsOid in nx.FsOids ?? Array.Empty<long>())
        {
            if (fsOid == 0) continue;
            long paddr = MacDeletedCollector.ResolveViaOmap(dev, nx.OmapOid, fsOid, bs);
            var bytes = paddr == 0 ? null : ReadExact(s, volumeOffset + paddr * bs, bs);
            var vol = bytes is null ? null : MacDeletedCollector.ParseVolumeSuperblock(bytes);
            if (vol is null) { unresolved++; continue; }
            var v = vol.Value;
            totalSnapshots += v.NumSnapshots;
            userReadable |= (v.FsFlags & 0x1) != 0 && v.Role is not (0x1 or 0x4 or 0x8 or 0x10 or 0xC0);   // System, Recovery, VM, Preboot, Update
            if ((v.FsFlags & 0x1) != 0) plainNames.Add(v.Name); else encryptedNames.Add(v.Name); // APFS_FS_UNENCRYPTED
        }

        onlySystemReadable = unresolved == 0 && !userReadable && plainNames.Count > 0 && encryptedNames.Count > 0;
        var parts = new List<string>();
        if (unresolved > 0)
            parts.Add($"APFS: the encryption state of {unresolved} volume{(unresolved == 1 ? "" : "s")} could not be read (their " +
                      "superblocks are not reachable through a single-leaf container object map), so " +
                      "whether this container's free space holds plaintext is unknown — not established as plaintext.");

        int resolved = encryptedNames.Count + plainNames.Count;
        if (resolved > 0 && plainNames.Count == 0)
            parts.Add($"APFS: every volume in this container ({resolved}: {string.Join(", ", encryptedNames)}) " +
                      "is encrypted (APFS_FS_UNENCRYPTED clear on all). Deleted data in its free space was " +
                      "written as ciphertext, and signature carving cannot recover plaintext from it — with or " +
                      "without the password; ForenSight does not decrypt raw blocks. On Apple Silicon and T2 " +
                      "Macs this holds even with FileVault off, since the Data volume is always encrypted at " +
                      "rest. The carve runs as requested; expect few or no validated objects, which here means " +
                      "\"unreadable\", not \"nothing was deleted\". Logical acquisition of the unlocked, mounted " +
                      "volume is the route to this machine's content.");
        else if (encryptedNames.Count > 0 && plainNames.Count > 0)
            parts.Add($"APFS: {encryptedNames.Count} of {resolved} volume{(resolved == 1 ? "" : "s")} in this container are encrypted " +
                      $"({string.Join(", ", encryptedNames)}); {string.Join(", ", plainNames)} are not. Free " +
                      "space is pooled at container level and APFS records no owner for a freed block, so any " +
                      "region carved here may be ciphertext left by an encrypted volume. A carved object that " +
                      "validates came from an unencrypted volume; unvalidated noise on this surface is expected, not a carving fault.");

        if (totalSnapshots > 0 || unresolved > 0)
            parts.Add($"Blocks held only by APFS snapshots ({(unresolved > 0 ? "unknown" : totalSnapshots.ToString())} " +
                      "snapshot(s) across this container's volumes) are allocated and were not scanned in " +
                      "free-space-only mode; deleted-file recovery's snapshot-vs-live diff covers them with names and timestamps.");

        return parts.Count == 0 ? null : string.Join(" ", parts);
    }

    /// <summary>Walk one free-queue B-tree node (fixed-KV: key {xid,paddr}, value = length; a ghost entry
    /// has no value and means length 1). Index-node values are child ephemeral oids, resolved through the
    /// SAME checkpoint map, never the volume object map. Depth-capped — this is hostile-input parsing.
    /// <paramref name="visited"/> refuses a repeated oid (a crafted/cyclic graph — e.g. sibling index nodes
    /// sharing one child would otherwise re-walk that child's whole subtree once per parent, blowing up
    /// exponentially with depth) and is also capped at <paramref name="dataBlocks"/> distinct nodes — more
    /// than the checkpoint data ring could legitimately hold. <paramref name="sfqCount"/> and
    /// <see cref="MaxExtents"/> bound <paramref name="runs"/>/<paramref name="walked"/> growth independently,
    /// so a single hostile leaf cannot grow either unbounded even within the depth/visited caps (B1, security
    /// audit 2026-09-29).</summary>
    private static bool WalkFreeQueueNode(
        Stream s, long volumeOffset, int bs, Dictionary<long, (long Paddr, long Size)> eph,
        long oid, int depth, List<(long Paddr, long Length)> runs, ref long walked, long containerBlockCount,
        HashSet<long> visited, long sfqCount, long dataBlocks)
    {
        if (depth > ApfsFreeQueueMaxDepth || !eph.TryGetValue(oid, out var loc)) return false;
        if (!visited.Add(oid) || visited.Count > dataBlocks) return false;
        var node = ReadExact(s, volumeOffset + loc.Paddr * bs, bs);
        if (node is null || !ChecksumValid(node) || MacDeletedCollector.ParseObjPhys(node).Subtype != 0x9) return false;

        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x20));
        if ((flags & 0x4) == 0) return false; // not BTNODE_FIXED_KV_SIZE — this reader only walks that shape
        bool isLeaf = (flags & 0x2) != 0;
        int nkeys = (int)BinaryPrimitives.ReadUInt32LittleEndian(node.AsSpan(0x24));
        if (nkeys is < 0 or > 200_000) return false;
        int tocStart = 0x38 + BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x28));
        int keyAreaStart = tocStart + BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(0x2A));
        int valAreaEnd = bs - ((flags & 0x1) != 0 ? 40 : 0); // BTNODE_ROOT -> btree_info_t trailer

        for (int i = 0; i < nkeys; i++)
        {
            if (walked > sfqCount || runs.Count > MaxExtents) return false; // already over budget — stop growing
            int e = tocStart + i * 4; // kvoff_t {u16 k; u16 v}
            if (e + 4 > node.Length) return false;
            int keyPos = keyAreaStart + BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(e));
            ushort vOff = BinaryPrimitives.ReadUInt16LittleEndian(node.AsSpan(e + 2));
            if (keyPos < 0 || keyPos + 16 > node.Length) return false;
            long paddr = (long)BinaryPrimitives.ReadUInt64LittleEndian(node.AsSpan(keyPos + 8));

            if (vOff == 0xFFFF) // ghost — no value stored; length is defined to be 1
            {
                // Bounds-checked exactly like a real run below (len=1): a hostile paddr must not become a
                // free extent the carver then sweeps at some address outside the container entirely.
                if (!isLeaf || paddr < 0 || paddr >= containerBlockCount) return false;
                runs.Add((paddr, 1));
                walked += 1;
                continue;
            }
            int valPos = valAreaEnd - vOff;
            if (valPos < 0 || valPos + 8 > node.Length) return false;
            if (isLeaf)
            {
                long len = (long)BinaryPrimitives.ReadUInt64LittleEndian(node.AsSpan(valPos));
                // len is checked against containerBlockCount BEFORE containerBlockCount-len is computed,
                // so that subtraction can never underflow regardless of how large a hostile len is.
                if (len <= 0 || len > containerBlockCount || paddr < 0 || paddr > containerBlockCount - len)
                    return false;
                runs.Add((paddr, len));
                walked += len;
            }
            else
            {
                long childOid = (long)BinaryPrimitives.ReadUInt64LittleEndian(node.AsSpan(valPos));
                if (!WalkFreeQueueNode(s, volumeOffset, bs, eph, childOid, depth + 1, runs, ref walked,
                        containerBlockCount, visited, sfqCount, dataBlocks))
                    return false;
            }
        }
        return true;
    }

    // ci_chunk_count (off+8) is parsed on-disk but this reader never needs it — the CIB/CAB walk below
    // gets its own chunk count from each chunk-info block directly.
    private readonly record struct ApfsSmDev(long BlockCount, int CibCount, int CabCount, long FreeCount, long AddrOffset);

    private static ApfsSmDev ParseSmDev(byte[] sm, int off) => new(
        (long)BinaryPrimitives.ReadUInt64LittleEndian(sm.AsSpan(off)),
        (int)BinaryPrimitives.ReadUInt32LittleEndian(sm.AsSpan(off + 16)),
        (int)BinaryPrimitives.ReadUInt32LittleEndian(sm.AsSpan(off + 20)),
        (long)BinaryPrimitives.ReadUInt64LittleEndian(sm.AsSpan(off + 24)),
        BinaryPrimitives.ReadUInt32LittleEndian(sm.AsSpan(off + 32)));

    /// <summary>Read an ephemeral object that may span several blocks, WRAPPING inside the checkpoint data
    /// ring rather than reading past its end — only the space manager itself is ever multi-block here.</summary>
    private static byte[]? ReadEphemeral(Stream s, long volumeOffset, int bs, long paddr, long sizeBytes, long dataBase, long dataBlocks)
    {
        // sizeBytes comes straight off an attacker-controlled checkpoint-map mapping entry (a u32, up to
        // 4 GB) — cap it before it sizes an allocation, and it can never legitimately exceed the ring
        // that holds it.
        if (sizeBytes <= 0 || sizeBytes > MaxTableBytes || dataBlocks <= 0) return null;
        long blocks = (sizeBytes + bs - 1) / bs;
        if (blocks > dataBlocks) return null;
        var buf = new byte[blocks * bs];
        long rel = ((paddr - dataBase) % dataBlocks + dataBlocks) % dataBlocks;
        for (long k = 0; k < blocks; k++)
        {
            long addr = dataBase + (rel + k) % dataBlocks;
            var blk = ReadExact(s, volumeOffset + addr * bs, bs);
            if (blk is null) return null;
            blk.CopyTo(buf.AsSpan((int)(k * bs)));
        }
        return buf;
    }

    /// <summary>APFS's checksum: Fletcher-64 over every little-endian u32 word from byte 8 to the end,
    /// compared against the u64 stored at byte 0. Every APFS object on disk starts with this.
    /// internal (not private): ApfsAllocationMapTests pins this against a real hdiutil-captured block.</summary>
    internal static ulong Fletcher64(ReadOnlySpan<byte> obj)
    {
        ulong s1 = 0, s2 = 0;
        const ulong mod = 0xFFFFFFFF;
        for (int i = 8; i + 4 <= obj.Length; i += 4)
        {
            ulong w = BinaryPrimitives.ReadUInt32LittleEndian(obj.Slice(i, 4));
            s1 = (s1 + w) % mod;
            s2 = (s2 + s1) % mod;
        }
        ulong c1 = mod - ((s1 + s2) % mod);
        ulong c2 = mod - ((s1 + c1) % mod);
        return (c2 << 32) | c1;
    }

    internal static bool ChecksumValid(ReadOnlySpan<byte> obj) =>
        obj.Length >= 8 && BinaryPrimitives.ReadUInt64LittleEndian(obj) == Fletcher64(obj);
}
