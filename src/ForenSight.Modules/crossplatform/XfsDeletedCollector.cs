using System.Buffers.Binary;
using ForenSight.Core;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Linux XFS deleted-file recovery — amends the Gateway #11 Linux tier (docs/decisions/
/// deleted-file-recovery-xfs-btrfs-amendment.md) to cover XFS, the default on RHEL/CentOS/Rocky/Alma.
/// XFS's analogue of ext4's jbd2 journal is the XFS log (internal by default, at superblock
/// <c>sb_logstart</c>): transactions that touch an inode journal a full image of its inode CORE, so a
/// deleted file's pre-unlink core (mode/size/timestamps/nlink=0) is recoverable the same way the ext4
/// tier recovers pre-delete inode-table blocks. Also walks each AG's AGI unlinked-inode buckets
/// (inodes unlinked while still open) — a second, independent recovery source, not log-derived.
///
/// XFS is BIG-ENDIAN on disk throughout (unlike ext4). All offsets below were verified against a real
/// mkfs.xfs v5 (CRC, bigtime) volume, not taken on faith — see the amendment doc for the byte dumps.
///
/// RUNTIME-GATED (Linux only) and ELEVATION-GATED (raw block-device access needs root), same posture
/// as <see cref="LinuxDeletedCollector"/>; shares its device-resolve/read/name/footprint helpers.
///
/// ponytail scope (v1, disclosed): v5 (CRC) superblocks only — v4 degrades to disclosed-empty. Deletion
/// signal is <c>di_nlink == 0</c> with a structurally legal core (the safe, ext4-proven signal); a bare
/// <c>di_mode == 0</c> is NOT treated as a second signal — too weak on its own, exactly the class of gap
/// that fabricated 2,414 ext4 "files". Name recovery via XDB3/XDD3 directory blocks is best-effort.
/// Content: format-2 (extents) files disclose metadata-only (extents are freed on unlink, same ceiling
/// as ext4); format-1 (local/inline) files may still carry their content bytes in the same captured
/// inode blob — presence is reported as a fact, the bytes themselves are not extracted (that is
/// Gateway #12 carving's job, not a collector's).
/// </summary>
internal static class XfsDeletedCollector
{
    private const string Sub = "XFS Log (Deleted)";
    private const int FactCap = 100_000;

    private const uint XfsbMagic = 0x58465342;      // "XFSB", offset 0, big-endian
    private const uint XagiMagic = 0x58414749;      // "XAGI"
    private const ushort InodeCoreMagic = 0x494E;   // "IN"
    private const uint XlogHeaderMagic = 0xFEEDBABE;
    private const uint XlogFmtLinuxLe = 1;            // xlog_rec_header.h_fmt: item payloads are native (LE) order
    private const uint NullAgIno = 0xFFFFFFFF;       // AGI unlinked-bucket / next_unlinked "empty" sentinel
    private const int InodeCoreV3Size = 176;         // magic..di_uuid, verified against a real inode dump
    private const uint FeatIncompatBigTime = 0x8;    // sb_features_incompat bit

    private const long MaxLogRegionBytes = 512L * 1024 * 1024;   // bound a hostile/corrupt sb_logblocks
    private const int MaxRecordDataBytes = 8 * 1024 * 1024;      // bound a hostile/corrupt h_len, then resync
    private const int MaxAgWalked = 100_000;                     // bound a hostile/corrupt sb_agcount
    private const int MaxUnlinkedChain = 64;                     // bound a corrupt/cyclic unlinked-bucket chain
    private const int MaxInlineExtents = 32;                     // bound a hostile/corrupt di_nextents
    private const int MaxLiteralAreaBytes = 2048 - InodeCoreV3Size; // ceiling: the largest legal inode size this tier allows

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Linux)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "XFS deleted-file recovery was skipped: this is not a Linux computer. Empty result set, no error.");
            return Array.Empty<Fact>();
        }
        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "XFS deleted-file recovery was skipped: it needs root access. Raw block-device access needs root and this process " +
                "is unprivileged. Re-run elevated to recover deleted XFS inodes. Only the trash tier ran.");
            return Array.Empty<Fact>();
        }

        var device = LinuxDeletedCollector.ResolveBlockDevice(context.TargetPath, out var fsType);
        if (device is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"XFS recovery found no disk for the target. Could not resolve a block device for target '{context.TargetPath}'. Point " +
                "--target at the XFS block device (e.g. /dev/sda1) or a path on a mounted XFS volume. Skipped.");
            return Array.Empty<Fact>();
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"XFS recovery is reading the disk directly, read-only. Opening raw block device '{device}' (read-only). Raw reads bypass the FS layer — " +
            "they do not update atime/mtime/ctime (satisfied). No write is ever issued to the device.");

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
                $"XFS recovery could not finish reading the disk. Raw device read failed ({ex.GetType().Name}: {ex.Message}) — partial or empty " +
                "result. Other tiers unaffected.");
        }
        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    // ---- orchestration: superblock → log walk (+ AGI unlinked lists) → recover deleted inodes -------

    private static void Recover(string moduleId, Stream dev, CollectionContext context, List<Fact> facts, string? fsType, CancellationToken ct)
    {
        var sbBytes = LinuxDeletedCollector.ReadAt(dev, 0, 512);
        var geo = sbBytes is null ? null : ParseSuperblock(sbBytes);
        if (geo is null || !geo.Value.IsV5)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, DescribeSuperblockFailure(sbBytes, fsType, geo));
            return;
        }
        var g = geo.Value;

        var deleted = new Dictionary<ulong, XfsInodeCore>();   // ino → recovered core (log tier)
        var unlinkedDeleted = new Dictionary<ulong, XfsInodeCore>(); // ino → recovered core (AGI tier)
        var names = new Dictionary<ulong, string>();            // ino → recovered filename (shortform + XDB3/XDD3)
        var childLinks = new Dictionary<long, (string Name, long? Parent)>(); // shortform-sourced only: ino → (name, owning-dir ino)
        var dirParent = new Dictionary<long, long>();           // shortform-sourced only: dir ino → its parent ino
        long liveInodesSeen = 0;       // magic+version+legal-type, but nlink != 0 — a normal journaled write, not a deletion
        long structurallyInvalid = 0;  // magic/version matched but everything else says "not a real inode" — coincidental/corrupt
        long namesFromShortform = 0, shortformRejected = 0, namesFromBlockDir = 0;

        if (g.LogStartBlock == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "XFS recovery cannot read an external log device. The superblock reports an external log device (sb_logstart=0) — this build only " +
                "reads the single target block device, so an external log is unreachable. Falling back to the " +
                "AGI unlinked-list tier only (in-AG, no log access needed).");
        }
        else
        {
            WalkLog(dev, g, facts, names, deleted, childLinks, dirParent, ref liveInodesSeen, ref structurallyInvalid,
                ref namesFromShortform, ref shortformRejected, ref namesFromBlockDir, ct);
        }

        WalkAgiUnlinkedLists(dev, g, unlinkedDeleted, ref structurallyInvalid, ct);

        // Path reconstruction (shortform-sourced names only — XDB3/XDD3 carries no owning-directory
        // reference, so those names can never gain a parent chain in this build).
        var paths = new Dictionary<ulong, (string? Path, string Confidence, string? Note)>();
        int pathComplete = 0, pathPartial = 0, pathRejected = 0, nameOnlyNoParent = 0;
        foreach (var ino in deleted.Keys)
        {
            if (!names.TryGetValue(ino, out var name)) continue; // no name at all → "none", the default below
            if (!childLinks.TryGetValue((long)ino, out var link) || link.Parent is not long parentIno)
            {
                nameOnlyNoParent++;
                paths[ino] = (null, "name_only",
                    "name came from XDB3/XDD3 block-form directory data, which carries no owning-directory " +
                    "reference in this build, so no parent chain is available");
                continue;
            }
            var chain = LinuxDeletedCollector.WalkJournalChain((long)g.RootIno, parentIno, name, dirParent, childLinks);
            if (chain.Complete && LinuxDeletedCollector.HasImpossibleIntermediate("", chain.Parts))
            {
                pathRejected++;
                paths[ino] = (null, "rejected_impossible",
                    "assembled path collides with a live filesystem entry that is not a directory where one was " +
                    "required — structurally impossible (probably inode reuse); not reported as a path");
            }
            else if (chain.Complete)
            {
                pathComplete++;
                paths[ino] = ("/" + string.Join('/', chain.Parts), "complete_journal",
                    "source: XFS shortform parent chain to the superblock root inode");
            }
            else
            {
                pathPartial++;
                paths[ino] = ("/" + string.Join('/', chain.Parts), "partial",
                    chain.Reason + " — live-filesystem cross-reference is not implemented for XFS in this build");
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"XFS recovery found deleted files. {deleted.Count} deleted inode(s) recovered from the internal log; " +
            $"{unlinkedDeleted.Count} more recovered from AGI unlinked-inode buckets (unlinked while still " +
            $"open). {liveInodesSeen} journaled inode snapshot(s) were live (nlink != 0) and correctly not " +
            $"reported. {structurallyInvalid} candidate slot(s) matched the 'in' magic + v3 version byte but " +
            "failed mode/format/size/timestamp validation and were rejected as coincidental or corrupt bytes, " +
            "not reported — the same fabricated-evidence risk the ext4 tier's 0xFF-fill bug taught us to guard " +
            "against. Accepted only slots with a legal POSIX file type, links_count 0, a legal di_format, a " +
            "non-negative plausible size, and plausible MACB timestamps. " +
            $"name recovery parses two directory layouts: shortform (xfs_dir2_sf — entries inline in a live " +
            $"or deleted directory's own inode; {namesFromShortform} name(s) recovered this way, " +
            $"{shortformRejected} candidate entries rejected for a truncated/implausible namelen, an embedded " +
            "NUL/'/', or a zero inode number) and block-form (XDB3/XDD3-tagged directory data blocks in the " +
            $"log; {namesFromBlockDir} name(s) recovered this way — these carry no owning-directory reference, " +
            "so they get path_confidence=name_only, never a reconstructed path). Not parsed: leaf-form/node-" +
            "form (B+tree-indexed) directories — a real directory that outgrew shortform falls back to those " +
            $"and is invisible to this build. {deleted.Count - names.Keys.Count(k => deleted.ContainsKey(k))} " +
            "of the log-tier deleted inode(s) above have no recovered name — this means 'not reachable by " +
            "this build' (the retained log window never carried that directory's entry, or it lived in an " +
            "unparsed leaf/node-form directory), never 'the file had no name'. Any recovered name may still " +
            "belong to an earlier tenant of a reused inode number, same caveat as the ext4 tier. " +
            $"path reconstruction (shortform-sourced names only): {pathComplete} reached the superblock root " +
            $"inode {g.RootIno} from journal evidence alone (path_confidence=complete_journal); {pathPartial} " +
            $"partial (chain broke — depth cap, cycle, or an ancestor directory's shortform entry was never " +
            $"journaled); {pathRejected} rejected as structurally impossible; {nameOnlyNoParent} name-only (no " +
            "parent context available). Unlike the ext4 tier, XFS partial chains are not cross-referenced " +
            "against the live filesystem in this build — a deferred, disclosed ceiling, not a silent gap. " +
            "content: format-2 (extents) files are metadata-only — XFS frees extents on unlink, same " +
            "ceiling as the ext4 tier; this report must not be read as \"these files can be carved back\". " +
            "Format-1 (local/inline) small files may still carry content bytes in the captured inode blob — " +
            "presence is disclosed as a artifact, not extracted. Note (verified on a real host): a normally-" +
            "closed unlink is usually logged after XFS's inode-free transaction has already reset mode and " +
            "size to 0 in the same operation — mode_octal '0' and size_bytes '0' mean the inode was fully " +
            "freed at the moment captured, not that the file was originally empty; is_directory is reported " +
            "as unknown (null) rather than false in that case for the same reason. An inode still unlinked-" +
            "while-open (not yet freed) instead retains its real mode/size, as seen from the AGI tier.");

        foreach (var (ino, core) in deleted)
        {
            if (facts.Count >= FactCap) break;
            names.TryGetValue(ino, out var name);
            var (path, confidence, note) = paths.TryGetValue(ino, out var p) ? p : (null, "none", null);
            facts.Add(ToFact(moduleId, ino, name, core, g, "XFS internal log (pre-unlink inode-core image)", path, confidence, note));
        }
        foreach (var (ino, core) in unlinkedDeleted)
        {
            if (facts.Count >= FactCap) break;
            if (deleted.ContainsKey(ino)) continue; // already reported from the log tier
            names.TryGetValue(ino, out var name);
            facts.Add(ToFact(moduleId, ino, name, core, g, "XFS AGI unlinked list (unlinked while still open)",
                null, "not_attempted", "path reconstruction is only attempted for the internal-log tier in this build"));
        }
    }

    private static void WalkLog(Stream dev, XfsGeometry g, List<Fact> facts, Dictionary<ulong, string> names,
        Dictionary<ulong, XfsInodeCore> deleted, Dictionary<long, (string Name, long? Parent)> childLinks,
        Dictionary<long, long> dirParent, ref long liveInodesSeen, ref long structurallyInvalid,
        ref long namesFromShortform, ref long shortformRejected, ref long namesFromBlockDir, CancellationToken ct)
    {
        long logStartByte = (long)g.LogStartBlock * g.BlockSize;
        long logRegionLen = Math.Min(g.LogBlocks * (long)g.BlockSize, MaxLogRegionBytes);
        const int Bb = 512; // xlog record framing is always 512-byte "log basic blocks", independent of fs block size

        long pos = 0;
        while (pos + Bb <= logRegionLen && facts.Count < FactCap)
        {
            ct.ThrowIfCancellationRequested();
            var hdr = LinuxDeletedCollector.ReadAt(dev, logStartByte + pos, Bb);
            if (hdr is null || hdr.Length < Bb || BinaryPrimitives.ReadUInt32BigEndian(hdr) != XlogHeaderMagic)
            {
                pos += Bb; // not a record header at this BB — resync one BB at a time
                continue;
            }
            uint len = BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(12));
            if (len == 0 || len > MaxRecordDataBytes)
            {
                pos += Bb;
                continue; // zero/hostile length — skip, don't trust it to size a read
            }
            int dataBbs = (int)((len + Bb - 1) / Bb);
            var data = LinuxDeletedCollector.ReadAt(dev, logStartByte + pos + Bb, dataBbs * Bb);
            if (data is not null)
            {
                UnmungeCycleData(hdr, data, Bb);
                // h_fmt (offset 300, always BE) says what byte order the ITEM payloads inside this
                // record use. Confirmed on a real host: op headers (oh_tid/oh_len) are always BE, but
                // an inode-core log item is a native-endian copy of the kernel's in-core struct — on
                // this (and virtually every real) host that's little-endian, verified against a real
                // record's transaction id and item count both round-tripping only under LE. Buffer-type
                // items (AGI/AGF/directory blocks) are unaffected — those are already-disk-formatted
                // bytes, which is why ScanForDirBlocks stays big-endian.
                bool le = hdr.Length >= 304 && BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(300)) == XlogFmtLinuxLe;
                if (le)
                    ScanForInodeCores(data, g, names, deleted, childLinks, dirParent, ref liveInodesSeen,
                        ref structurallyInvalid, ref namesFromShortform, ref shortformRejected);
                ScanForDirBlocks(data, names, ref namesFromBlockDir);
            }
            pos += (long)Bb + (long)dataBbs * Bb;
        }
    }

    /// <summary>Each xlog record header saves the true first 4 bytes of up to its first 64 data BBs (the
    /// on-disk copy is overwritten with the record's cycle number so log recovery can detect a partially
    /// stale tail). Undo that swap before interpreting the data — otherwise the first 4 bytes of every
    /// 512-byte data sector after the first are corrupted, which would silently truncate/misread whatever
    /// structure starts there. Records &gt;64 BBs (32 KiB) leave later BBs un-unmunged — a disclosed, rare
    /// ceiling (v1 records seen in practice are a handful of BBs).</summary>
    private static void UnmungeCycleData(byte[] hdr, byte[] data, int bb)
    {
        int bbs = Math.Min(data.Length / bb, 64);
        for (int b = 0; b < bbs; b++)
        {
            int hdrOff = 44 + b * 4;
            if (hdrOff + 4 > hdr.Length) break;
            Array.Copy(hdr, hdrOff, data, b * bb, 4);
        }
    }

    private static void ScanForInodeCores(byte[] data, XfsGeometry g, Dictionary<ulong, string> names,
        Dictionary<ulong, XfsInodeCore> deleted, Dictionary<long, (string Name, long? Parent)> childLinks,
        Dictionary<long, long> dirParent, ref long liveInodesSeen, ref long structurallyInvalid,
        ref long namesFromShortform, ref long shortformRejected)
    {
        for (int i = 0; i + InodeCoreV3Size <= data.Length; i++)
        {
            if (BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(i)) != InodeCoreMagic)
                continue;
            var core = ParseInodeCore(data.AsSpan(i, Math.Min(InodeCoreV3Size + MaxInlineExtents * 16, data.Length - i)), littleEndian: true);
            if (core is null)
                continue; // wrong version byte — not even a plausible v3 core, not counted (too weak a match to call a rejection)
            if (!IsStructurallyLegal(core))
            {
                structurallyInvalid++;
                continue;
            }
            // Shortform directory entries live in the OWNING directory's own inode — harvest regardless of
            // whether that directory itself is live or deleted, since it's names of its (possibly deleted)
            // children we're after, not the directory's own status.
            if (core.IsDirectory && core.Format == 1)
                HarvestShortformDirNames(data, i, core, names, childLinks, dirParent, ref namesFromShortform, ref shortformRejected);
            if (core.Nlink != 0)
            {
                liveInodesSeen++;
                continue;
            }
            if (!IsPlausibleTime(core, g)) { structurallyInvalid++; continue; }
            if (!deleted.ContainsKey(core.Ino))
                deleted[core.Ino] = core;
        }
    }

    // di_forkoff (byte 82 of the core) caps the data fork's literal area at forkoff*8 bytes when an
    // attribute fork follows; 0 means the data fork owns the whole remaining literal area. The inode
    // core and its data-fork literal area are logged as SEPARATE xlog iovec regions, each wrapped in its
    // own 12-byte xlog_op_header — verified on the real host (the 12 bytes right after the core decode
    // as a plausible op_header: oh_len there equalled di_size rounded up to 4 bytes, every time).
    private const int InodeDataForkOpHeaderGap = 12;

    private static void HarvestShortformDirNames(byte[] data, int i, XfsInodeCore core, Dictionary<ulong, string> names,
        Dictionary<long, (string Name, long? Parent)> childLinks, Dictionary<long, long> dirParent,
        ref long namesFromShortform, ref long shortformRejected)
    {
        int forkOff = data[i + 82];
        int litStart = i + InodeCoreV3Size + InodeDataForkOpHeaderGap;
        int litLen = Math.Min(data.Length - litStart, forkOff != 0 ? forkOff * 8 : MaxLiteralAreaBytes);
        if (litLen <= 0) return;
        var sf = ParseShortformDir(data.AsSpan(litStart, litLen));
        if (sf is null) return;
        shortformRejected += sf.Value.Rejected;
        foreach (var entry in sf.Value.Entries)
        {
            if (!names.ContainsKey(entry.Ino)) { names[entry.Ino] = entry.Name; namesFromShortform++; }
            if (!childLinks.ContainsKey((long)entry.Ino))
                childLinks[(long)entry.Ino] = (entry.Name, (long)core.Ino);
        }
        if (sf.Value.Parent != 0 && !dirParent.ContainsKey((long)core.Ino))
            dirParent[(long)core.Ino] = (long)sf.Value.Parent;
    }

    private static void ScanForDirBlocks(byte[] data, Dictionary<ulong, string> names, ref long namesFromBlockDir)
    {
        // XDB3 (single-block dir) / XDD3 (multi-block dir data block) — best-effort name re-linking,
        // same posture as the ext4 tier's journaled-directory-block harvest. No owning-directory
        // reference is available here (unlike shortform), so these names get no parent chain.
        for (int i = 0; i + 4 <= data.Length; i++)
        {
            uint magic = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(i));
            if (magic != 0x58444233 && magic != 0x58444433) // "XDB3", "XDD3"
                continue;
            int limit = Math.Min(data.Length, i + 4096); // one dir block's worth, bounded
            foreach (var (ino, name) in ParseDataBlockEntries(data.AsSpan(i, limit - i)))
            {
                if (!names.ContainsKey(ino)) { names[ino] = name; namesFromBlockDir++; }
            }
        }
    }

    internal readonly record struct DataBlockEntry(ulong Ino, string Name);

    // xfs_dir3_data_hdr = xfs_dir3_blk_hdr(48: magic+crc+blkno+lsn+uuid+owner) + bestfree[3](12) = 60,
    // verified on a real host (owner field decoded the real owning directory's inode; a coincidental
    // earlier assumption of 48 silently misaligned every entry). Entries: inumber(8 BE) + namelen(u8) +
    // name + ftype(1, v5) + tag(2). A REAL, on-disk data block packs entries back-to-back right after the
    // header — BUT a buffer-type log item only captures the transaction's DIRTY sub-regions (same finding
    // as the AGI tier's docstring), so a journal-captured block can have unrelated/stale bytes sitting
    // between the header and the first entry that actually changed. So this scans byte-by-byte for
    // anywhere a structurally plausible entry starts, rather than trusting a fixed stride from offset 60 —
    // verified on a real host (found a real 'beta'/'BIG-DELETED.bin' pair starting 36 bytes past offset 60).
    internal static IReadOnlyList<DataBlockEntry> ParseDataBlockEntries(ReadOnlySpan<byte> block)
    {
        const int HdrSize = 60;
        var result = new List<DataBlockEntry>();
        for (int pos = HdrSize; pos + 9 <= block.Length; pos++)
        {
            ulong ino = BinaryPrimitives.ReadUInt64BigEndian(block[pos..]);
            if (ino == 0) continue;
            int nameLen = block[pos + 8];
            if (nameLen == 0 || nameLen > 255 || pos + 9 + nameLen > block.Length) continue;
            var name = System.Text.Encoding.UTF8.GetString(block.Slice(pos + 9, nameLen));
            if (LinuxDeletedCollector.IsPlausibleName(name))
                result.Add(new DataBlockEntry(ino, name));
        }
        return result;
    }

    /// <summary>Walk every AG's on-disk AGI unlinked buckets. Reads the FINAL, fully-written-back block
    /// only — deliberately does NOT also scan the log for "XAGI"-tagged buffer items. Tried that and
    /// reverted it: verified on a real host that a buffer-type log item logs only its DIRTY REGIONS
    /// (#regs/bmap), not necessarily the whole block, so bytes past whatever region actually changed in
    /// a given transaction are leftover/unrelated log content — even after adding <see cref="IsPlausibleAgi"/>
    /// geometry cross-checks, two matches with fully correct seqno/length/count still carried wild bucket
    /// values, because the header fields were genuinely logged but the bucket-array region wasn't. That
    /// makes the ceiling here real and disclosed: a very recently unlinked-while-open inode whose AGI
    /// update hasn't been written back to its final block yet is legitimately invisible to this tier
    /// (the log tier's ordinary inode-core scan often still catches the same inode's own unlink-transaction
    /// independently — see the dedup in <see cref="Recover"/>).</summary>
    private static void WalkAgiUnlinkedLists(Stream dev, XfsGeometry g, Dictionary<ulong, XfsInodeCore> unlinkedDeleted,
        ref long structurallyInvalid, CancellationToken ct)
    {
        int agCount = (int)Math.Min(g.AgCount, MaxAgWalked);
        for (int agno = 0; agno < agCount; agno++)
        {
            ct.ThrowIfCancellationRequested();
            long agStart = (long)agno * g.AgBlocks * g.BlockSize;
            var agi = LinuxDeletedCollector.ReadAt(dev, agStart + (long)g.SectorSize * 2, 296);
            if (agi is null || agi.Length < 296 || BinaryPrimitives.ReadUInt32BigEndian(agi) != XagiMagic || !IsPlausibleAgi(agi, g))
                continue;
            WalkUnlinkedBuckets(dev, g, agi, unlinkedDeleted, ref structurallyInvalid);
        }
    }

    /// <summary>Real AGI fields agree with the volume's own geometry (seqno is a real AG index, length
    /// is a real AG size, count is a whole number of 64-inode chunks). A coincidental byte match almost
    /// never satisfies all four simultaneously — this is what caught the false positive above.</summary>
    internal static bool IsPlausibleAgi(ReadOnlySpan<byte> agi, XfsGeometry g)
    {
        uint seqno = BinaryPrimitives.ReadUInt32BigEndian(agi[8..]);
        uint length = BinaryPrimitives.ReadUInt32BigEndian(agi[12..]);
        uint count = BinaryPrimitives.ReadUInt32BigEndian(agi[16..]);
        uint freecount = BinaryPrimitives.ReadUInt32BigEndian(agi[28..]);
        return seqno < g.AgCount && length > 0 && length <= g.AgBlocks
            && count > 0 && count <= 10_000_000 && count % 64 == 0 && freecount <= count;
    }

    private static void WalkUnlinkedBuckets(Stream dev, XfsGeometry g, ReadOnlySpan<byte> agi,
        Dictionary<ulong, XfsInodeCore> unlinkedDeleted, ref long structurallyInvalid)
    {
        for (int bucket = 0; bucket < 64; bucket++)
        {
            uint ino = BinaryPrimitives.ReadUInt32BigEndian(agi[(40 + bucket * 4)..]);
            int chainGuard = 0;
            while (ino != NullAgIno && ino != 0 && chainGuard++ < MaxUnlinkedChain)
            {
                var inodeBytes = ReadInodeByNumber(dev, g, ino);
                var core = inodeBytes is null ? null : ParseInodeCore(inodeBytes);
                if (core is null || !IsStructurallyLegal(core) || core.Nlink != 0)
                {
                    if (core is not null) structurallyInvalid++; // walked to it via a real pointer, but it doesn't check out
                    break; // can't trust "next" from an inode that didn't validate
                }
                if (!unlinkedDeleted.ContainsKey(core.Ino))
                    unlinkedDeleted[core.Ino] = core;
                ino = core.NextUnlinked;
            }
        }
    }

    private static Fact ToFact(string moduleId, ulong ino, string? name, XfsInodeCore core, XfsGeometry g, string source,
        string? path, string pathConfidence, string? pathNote)
    {
        var extents = core.Format == 2 && core.Extents.Count > 0
            ? string.Join("; ", core.Extents.Select(e => $"blk {e.StartBlock} x{e.BlockCount}"))
            : null;
        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["inode"] = ino.ToString(),
                ["file_name"] = name,
                ["full_path"] = path,
                ["path_confidence"] = pathConfidence,
                ["path_note"] = pathNote,
                // mode==0 means the free transaction already wiped the type bits — report unknown, not a fabricated "false".
                ["is_directory"] = core.Mode == 0 ? null : (core.IsDirectory ? "true" : "false"),
                ["mode_octal"] = Convert.ToString(core.Mode, 8),
                ["size_bytes"] = core.Size.ToString(),
                ["links_count"] = core.Nlink.ToString(),
                ["format"] = core.Format switch { 0 => "dev", 1 => "local", 2 => "extents", 3 => "btree", _ => core.Format.ToString() },
                ["modified_utc"] = XfsTimeIso(core.MtimeRaw, g),
                ["accessed_utc"] = XfsTimeIso(core.AtimeRaw, g),
                // XFS has no i_dtime — ctime is updated by unlink() same as any metadata change, so it is
                // the closest available proxy for "when this deletion happened", not an exact field.
                ["changed_utc_deletion_proxy"] = XfsTimeIso(core.CtimeRaw, g),
                ["extents"] = extents,
                ["recoverable"] = extents is not null ? "true" : "false",
                ["content_inline_present"] = core.Format == 1 && core.Size > 0 ? "true" : "false",
                ["source"] = source,
            });
    }

    // ---- pure parsers (no I/O — the tested core) ------------------------------------------------

    internal readonly record struct XfsGeometry(
        int BlockSize, int SectorSize, uint AgBlocks, uint AgCount, int AgBlkLog, int InopBlog,
        int InodeSize, ulong RootIno, ulong LogStartBlock, uint LogBlocks, bool IsV5, bool BigTime);

    /// <summary>Parse the XFS superblock (the first 512 bytes of the device, big-endian). Returns null
    /// only if the magic itself is wrong; a magic-valid-but-non-V5 volume is returned with IsV5=false so
    /// the caller can disclose "v4, unsupported" distinctly from "not XFS at all".</summary>
    internal static XfsGeometry? ParseSuperblock(ReadOnlySpan<byte> sb)
    {
        if (sb.Length < 232 || BinaryPrimitives.ReadUInt32BigEndian(sb) != XfsbMagic)
            return null;

        int blockSize = (int)BinaryPrimitives.ReadUInt32BigEndian(sb[4..]);
        if (blockSize < 512 || blockSize > 65536 || (blockSize & (blockSize - 1)) != 0)
            return null; // legal XFS block size is a power of two, 512B..64KiB — reject a hostile/corrupt claim

        ulong rootIno = BinaryPrimitives.ReadUInt64BigEndian(sb[56..]);
        ulong logStart = BinaryPrimitives.ReadUInt64BigEndian(sb[48..]);
        uint agBlocks = BinaryPrimitives.ReadUInt32BigEndian(sb[84..]);
        uint agCount = BinaryPrimitives.ReadUInt32BigEndian(sb[88..]);
        uint logBlocks = BinaryPrimitives.ReadUInt32BigEndian(sb[96..]);
        ushort versionNum = BinaryPrimitives.ReadUInt16BigEndian(sb[100..]);
        ushort sectSize = BinaryPrimitives.ReadUInt16BigEndian(sb[102..]);
        ushort inodeSize = BinaryPrimitives.ReadUInt16BigEndian(sb[104..]);
        int agBlkLog = sb[124];
        int inopBlog = sb[123];
        if (sectSize < 512 || sectSize > 32768 || inodeSize < 256 || inodeSize > 2048 || agBlkLog is < 1 or > 31)
            return null; // guards downstream shift/divide + inode-slice bounds

        bool isV5 = (versionNum & 0x000F) == 5;
        uint featuresIncompat = sb.Length >= 220 ? BinaryPrimitives.ReadUInt32BigEndian(sb[216..]) : 0;

        return new XfsGeometry(
            BlockSize: blockSize, SectorSize: sectSize, AgBlocks: agBlocks, AgCount: agCount,
            AgBlkLog: agBlkLog, InopBlog: inopBlog, InodeSize: inodeSize, RootIno: rootIno,
            LogStartBlock: logStart, LogBlocks: logBlocks, IsV5: isV5,
            BigTime: isV5 && (featuresIncompat & FeatIncompatBigTime) != 0);
    }

    internal static string DescribeSuperblockFailure(byte[]? sb, string? fsType, XfsGeometry? geo)
    {
        var fsNote = fsType is null
            ? "filesystem type could not be determined (raw device target, or no matching /proc/self/mountinfo entry)"
            : $"detected filesystem type is '{fsType}'";
        var reason = geo is not null
            ? "an XFS superblock is present, but it is not a V5 (CRC-enabled) volume — legacy V4 XFS is unsupported in this build"
            : (sb is not null && sb.Length >= 4 && BinaryPrimitives.ReadUInt32BigEndian(sb) == XfsbMagic
                ? "an XFS superblock magic is present but its geometry failed validation (corrupt or hostile superblock)"
                : "no XFS superblock found (bad magic)");
        return $"XFS recovery could not read the layout of this disk. {reason} — {fsNote}. The XFS log recovery tier covers V5 XFS only; this is a " +
            "capability limit of this build, not a finding of \"no deleted files\" on this volume. Skipped.";
    }

    internal sealed class XfsInodeCore
    {
        public ushort Mode { get; init; }
        public byte Version { get; init; }
        public byte Format { get; init; }
        public uint Nlink { get; init; }
        public ulong Size { get; init; }
        public uint Nextents { get; init; }
        public ulong AtimeRaw { get; init; }
        public ulong MtimeRaw { get; init; }
        public ulong CtimeRaw { get; init; }
        public ulong Ino { get; init; }
        public uint NextUnlinked { get; init; }
        public IReadOnlyList<(long StartBlock, long BlockCount)> Extents { get; init; } = Array.Empty<(long, long)>();
        public bool IsDirectory => (Mode & 0xF000) == 0x4000;
    }

    /// <summary>Parse a v3 (CRC) XFS inode core (176 bytes) plus, for format-2 (extents) inodes, its
    /// inline bmbt extent records immediately following. Requires <c>di_magic</c>=="IN" (checked by the
    /// caller before calling this, in whichever byte order matches <paramref name="littleEndian"/>) and
    /// <c>di_version</c>==3; anything else returns null.
    ///
    /// <paramref name="littleEndian"/>: an inode core read from its NORMAL on-disk location (via
    /// <see cref="ReadInodeByNumber"/>, e.g. the AGI-unlinked-list tier) is always big-endian, like every
    /// other persistent XFS structure — default <c>false</c>. An inode core CAPTURED IN THE LOG is a
    /// native-endian copy of the kernel's in-core struct (little-endian on this and virtually every real
    /// host) — verified on a real volume: the embedded xfs_trans_header's transaction id and item count
    /// only decoded correctly as little-endian, confirmed against xfs_logprint's independent decode of
    /// the same bytes. Buffer-type log items (AGI/AGF/directory blocks) are NOT affected — those are
    /// already-disk-formatted bytes copied verbatim, which is why <see cref="ScanForDirBlocks"/> and the
    /// AGI parsing stay big-endian unconditionally.</summary>
    internal static XfsInodeCore? ParseInodeCore(ReadOnlySpan<byte> b, bool littleEndian = false)
    {
        if (b.Length < InodeCoreV3Size)
            return null;
        byte version = b[4];
        if (version != 3)
            return null;
        byte format = b[5];

        uint nextents = littleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(b[76..]) : BinaryPrimitives.ReadUInt32BigEndian(b[76..]);
        var core = new XfsInodeCore
        {
            Mode = littleEndian ? BinaryPrimitives.ReadUInt16LittleEndian(b[2..]) : BinaryPrimitives.ReadUInt16BigEndian(b[2..]),
            Version = version,
            Format = format,
            Nlink = littleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(b[16..]) : BinaryPrimitives.ReadUInt32BigEndian(b[16..]),
            AtimeRaw = littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(b[32..]) : BinaryPrimitives.ReadUInt64BigEndian(b[32..]),
            MtimeRaw = littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(b[40..]) : BinaryPrimitives.ReadUInt64BigEndian(b[40..]),
            CtimeRaw = littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(b[48..]) : BinaryPrimitives.ReadUInt64BigEndian(b[48..]),
            Size = littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(b[56..]) : BinaryPrimitives.ReadUInt64BigEndian(b[56..]),
            Nextents = nextents,
            NextUnlinked = littleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(b[96..]) : BinaryPrimitives.ReadUInt32BigEndian(b[96..]),
            Ino = littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(b[152..]) : BinaryPrimitives.ReadUInt64BigEndian(b[152..]),
            Extents = format == 2 ? ParseInlineExtents(b, (int)nextents, littleEndian) : Array.Empty<(long, long)>(),
        };
        return core;
    }

    /// <summary>Decode inline xfs_bmbt_rec entries (16 bytes each, packed bitfields: 1-bit flag, 54-bit
    /// startoff, 52-bit startblock split 9/43 across the two words, 21-bit blockcount) that follow the
    /// inode core for a small format-2 file. Bit layout verified against a real &gt;1-extent XFS file
    /// (blockcount matched the file's actual size in blocks). <paramref name="littleEndian"/> — same
    /// meaning as <see cref="ParseInodeCore"/>: the two 64-bit words are read in whichever order the
    /// surrounding inode core was (on-disk BE vs in-log native); the bit-packing formula itself is
    /// unaffected once the words are correctly assembled. Bounded by <see cref="MaxInlineExtents"/> —
    /// di_nextents is attacker-controlled.</summary>
    internal static IReadOnlyList<(long StartBlock, long BlockCount)> ParseInlineExtents(ReadOnlySpan<byte> b, int nextents, bool littleEndian = false)
    {
        var result = new List<(long, long)>();
        int count = Math.Min(nextents, MaxInlineExtents);
        for (int i = 0; i < count; i++)
        {
            int off = InodeCoreV3Size + i * 16;
            if (off + 16 > b.Length) break;
            ulong l0 = littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(b[off..]) : BinaryPrimitives.ReadUInt64BigEndian(b[off..]);
            ulong l1 = littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(b[(off + 8)..]) : BinaryPrimitives.ReadUInt64BigEndian(b[(off + 8)..]);
            long startBlockHi = (long)(l0 & 0x1FF);
            long startBlockLo = (long)(l1 >> 21);
            long startBlock = (startBlockHi << 43) | startBlockLo;
            long blockCount = (long)(l1 & 0x1F_FFFF);
            if (blockCount <= 0 || blockCount > 100_000_000) break; // implausible — stop rather than trust further
            result.Add((startBlock, blockCount));
        }
        return result;
    }

    internal readonly record struct SfDirEntry(ulong Ino, string Name);
    internal readonly record struct SfDirResult(ulong Parent, IReadOnlyList<SfDirEntry> Entries, int Rejected);

    // xfs_dir2_sf_hdr: count(u8) + i8count(u8) + parent inode (4B if i8count==0 else 8B), then `count`
    // entries of namelen(u8) + offset(2B, unused here) + name + ftype(1B, v5 always carries it — verified:
    // mkfs.xfs forces ftype for crc=1) + child inode (same width as parent). Verified byte-for-byte against
    // a real volume via xfs_db (see the amendment doc). No padding between entries, unlike ext4 dirents.
    // Inode-number fields (parent + every child) are ALWAYS big-endian, even when this blob was captured
    // from an LE-tagged log record — verified on the real host: they're raw get_unaligned_be32-style byte
    // arrays in the kernel, never loaded into a native-endian in-core field the way the surrounding dinode
    // core's mode/size/nlink are. Unlike ParseInodeCore, there is no littleEndian variant of this struct.
    internal static SfDirResult? ParseShortformDir(ReadOnlySpan<byte> lit)
    {
        if (lit.Length < 6) return null; // shorter than count+i8count+the smallest legal parent field
        int count = lit[0];
        int inoWidth = lit[1] != 0 ? 8 : 4;
        int pos = 2;
        if (pos + inoWidth > lit.Length) return null;
        ulong parent = ReadIno(lit, pos, inoWidth);
        pos += inoWidth;

        var entries = new List<SfDirEntry>();
        int rejected = 0;
        for (int e = 0; e < count; e++)
        {
            if (pos + 1 > lit.Length) { rejected++; break; } // can't even read namelen — truncated, stop
            int namelen = lit[pos];
            if (namelen == 0) { rejected++; break; } // never legal — stop rather than misread what follows
            int ftypePos = pos + 1 + 2 + namelen; // namelen + offset(2) + name
            if (ftypePos + 1 + inoWidth > lit.Length) { rejected++; break; } // ftype + inode must also fit
            var nameBytes = lit.Slice(pos + 3, namelen);
            ulong childIno = ReadIno(lit, ftypePos + 1, inoWidth);
            pos = ftypePos + 1 + inoWidth;
            var name = System.Text.Encoding.UTF8.GetString(nameBytes); // never throws (replacement fallback)
            if (childIno == 0 || !LinuxDeletedCollector.IsPlausibleName(name)) { rejected++; continue; }
            entries.Add(new SfDirEntry(childIno, name));
        }
        return new SfDirResult(parent, entries, rejected);
    }

    private static ulong ReadIno(ReadOnlySpan<byte> b, int off, int width) =>
        width == 8 ? BinaryPrimitives.ReadUInt64BigEndian(b[off..]) : BinaryPrimitives.ReadUInt32BigEndian(b[off..]);

    /// <summary>Verified on a real host: XFS's inode-free path zeroes di_mode in the SAME transaction
    /// that sets nlink to 0 (25 of 25 real deletions logged this way — mode 00, not a stale valid type),
    /// so di_mode==0 is only accepted when nlink==0 too — never for a live inode, where it would be
    /// nonsensical. This does NOT reopen the ext4-style fill-block bug: a genuinely blank/never-used
    /// slot fails the di_magic=="IN" check the caller applies before this ever runs (0x00 fill gives
    /// magic 0x0000, 0xFF fill gives 0xFFFF), and the caller's timestamp-plausibility check separately
    /// rejects an all-zero-timestamp slot regardless of mode.</summary>
    private static bool IsStructurallyLegal(XfsInodeCore core) =>
        core.Format <= 3
        && core.Size <= 64L * 1024 * 1024 * 1024 * 1024 // 64 TiB ceiling — a fabricated/fill size would dwarf this
        && (LinuxDeletedCollector.IsValidFileType(core.Mode) || (core.Nlink == 0 && core.Mode == 0));

    /// <summary>Rejects the ext4-style failure mode (a fill/corrupt block whose bytes coincidentally
    /// decode to a plausible-looking but impossible date) by requiring all three MACB timestamps decode
    /// to a real calendar year, not just a non-zero raw value.</summary>
    private static bool IsPlausibleTime(XfsInodeCore core, XfsGeometry g) =>
        IsPlausibleYear(core.AtimeRaw, g) && IsPlausibleYear(core.MtimeRaw, g) && IsPlausibleYear(core.CtimeRaw, g);

    private static bool IsPlausibleYear(ulong raw, XfsGeometry g)
    {
        var iso = XfsTimeIso(raw, g);
        if (iso is null) return false;
        int year = DateTime.Parse(iso, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind).Year;
        return year is >= 1990 and <= 2100;
    }

    /// <summary>Decode an on-disk XFS inode timestamp. Bigtime (default since ~2021, feature-gated at
    /// the filesystem level): one 64-bit big-endian nanosecond count from epoch offset -2^31 seconds
    /// (1901-12-13, the classic signed-32-bit time_t floor) — formula verified against a real inode
    /// whose xfs_db-decoded value matched a known wall-clock time to the nanosecond. Legacy (non-bigtime):
    /// plain 32-bit seconds + 32-bit nanoseconds, both big-endian.</summary>
    internal static string? XfsTimeIso(ulong raw, XfsGeometry g)
    {
        if (raw == 0) return null;
        long unixSeconds;
        long nanos;
        if (g.BigTime)
        {
            unixSeconds = (long)(raw / 1_000_000_000UL) - 2_147_483_648L;
            nanos = (long)(raw % 1_000_000_000UL);
        }
        else
        {
            unixSeconds = (long)(raw >> 32);
            nanos = (long)(raw & 0xFFFFFFFF);
        }
        try
        {
            var dt = DateTimeOffset.FromUnixTimeSeconds(unixSeconds).UtcDateTime.AddTicks(nanos / 100);
            return dt.ToString("O");
        }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    // ---- device I/O helpers (Linux-only; not unit-tested here) -----------------------------------

    /// <summary>Resolve an absolute inode number to its raw byte offset on the device: AG number and
    /// in-AG inode index come out of the top/bottom bits of the number (split at agblklog+inopblog),
    /// then AG-relative block × blocksize + slot × inodesize. Formula verified: it reproduced the exact
    /// byte offset of a real inode independently confirmed via `xfs_db -c "inode N" -c print`.</summary>
    private static byte[]? ReadInodeByNumber(Stream dev, XfsGeometry g, ulong ino)
    {
        int shift = g.AgBlkLog + g.InopBlog;
        if (shift is <= 0 or >= 63) return null;
        ulong agno = ino >> shift;
        if (agno >= g.AgCount) return null; // out-of-range AG — a corrupt/hostile pointer, not a real inode
        ulong agIno = ino & ((1UL << shift) - 1);
        ulong agBno = agIno >> g.InopBlog;
        ulong slot = agIno & ((1UL << g.InopBlog) - 1);
        if (agBno >= g.AgBlocks) return null;
        long byteOffset = (long)agno * g.AgBlocks * g.BlockSize + (long)agBno * g.BlockSize + (long)slot * g.InodeSize;
        return LinuxDeletedCollector.ReadAt(dev, byteOffset, g.InodeSize);
    }
}
