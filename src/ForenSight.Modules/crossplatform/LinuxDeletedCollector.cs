using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Linux ext4 deleted-file recovery — the Linux metadata tier of Deleted-File Recovery
/// (docs/gateways/deleted-file-recovery.md §6 Amendment, Option B; the extundelete/ext4magic
/// technique reimplemented in managed C#). ext4 zeroes a deleted inode's extent tree in the LIVE
/// inode, so live-inode undelete fails — but the <b>jbd2 journal</b> retains recent copies of the
/// inode-table blocks, so parsing the journal recovers deleted files' inode number, size, MACB
/// timestamps (incl. deletion time <c>i_dtime</c>), and the extent cluster list (content recoverable
/// while the blocks aren't yet overwritten). Directory blocks captured in the journal are scanned to
/// re-link filenames where possible — both the live rec_len entry chain (<see cref="ParseDirBlock"/>)
/// AND directory-block SLACK (<see cref="ParseDirBlockSlack"/>: a name+inode ext4's unlink spliced out
/// of the chain by extending the PREVIOUS entry's rec_len over it, rather than zeroing it, so the freed
/// bytes survive and are byte-scanned rather than trusted-by-stride). Because ext4 reuses inode numbers,
/// a slack-carved name is corroborated against the recovered inode's own S_IFMT before it is trusted
/// (<see cref="FileTypeCorroborates"/>); two or more surviving names for one inode are reported, never
/// picked (<see cref="ResolveSlackCandidates"/>, <c>path_confidence=name_ambiguous</c>).
///
/// RUNTIME-GATED (Linux only → empty set elsewhere, never throws) and ELEVATION-GATED (raw block-device
/// access needs root). Raw reads bypass the FS layer → no atime mutation (§3). The byte-level parsers
/// (<see cref="ParseSuperblock"/>, <see cref="ParseInode"/>, <see cref="ParseDirBlock"/>,
/// <see cref="ParseDirBlockSlack"/>, <see cref="ParseDescriptorTags"/>) are pure and unit-tested; the
/// block-device orchestration is Linux-only (no ext4 volume on the macOS/Windows dev hosts), same
/// posture as the NTFS $MFT tier.
///
/// ponytail scope (v2, disclosed): depth-0 (inline) + one-level extent index trees; standard 256-byte
/// inodes; jbd2 v2/v3 tags. Directory-block slack carving (Phase 2, docs/PLAN-EXT4-DELETED-RECOVERY.md)
/// lifts the htree ceiling for NAMING only — htree LEAF blocks are ordinary dirent blocks, byte-identical
/// to a small directory's block. CONFIRMED ON A REAL HOST 2026-09-12 (docs/LINUX-VM-PROGRESS.md): 200 of 200
/// files deleted from an htree-promoted directory recovered their exact filename, 0 wrong names, and 0 of
/// 400 live controls in the same directory were named as deleted, so the scan reads htree LEAF blocks
/// without fabricating a name out of an INDEX block's (hash, block) pairs (plan §3.4). PATHS for those same
/// files remain out of reach and are reported name_only: ext4 stores '.' and '..' only in an htree
/// directory's ROOT block, so a name carved from a LEAF block carries no self-reference identifying the
/// directory that owned it (0 of 200 got a full path, by design, not by failure — see ComputePath's
/// name_only note). Upgrade path: map the journaled block number back to a live directory's extents.
/// Still deferred: legacy (non-extent) block maps, inline-data
/// inodes, deep (&gt;1) extent index nesting, and htree ENUMERATION (this collector still names by
/// inode-number lookup, never walks a directory in hash order) — upgrade path when a real ext4 corpus
/// demands it.
/// </summary>
internal static class LinuxDeletedCollector
{
    private const string Sub = "ext4 Journal (Deleted)";
    private const int FactCap = 100_000;

    // ext4 on-disk constants (little-endian).
    private const ushort Ext4Magic = 0xEF53;
    private const uint IncompatExtents = 0x40;
    private const uint Incompat64Bit = 0x80;
    private const uint ExtentsFlag = 0x80000;   // inode i_flags: uses extent tree
    private const ushort ExtentHeaderMagic = 0xF30A;

    // jbd2 journal constants (big-endian on disk).
    private const uint Jbd2Magic = 0xC03B3998;
    private const int Jbd2Descriptor = 1;
    private const uint Jbd2FlagSameUuid = 0x2;
    private const uint Jbd2FlagLastTag = 0x8;
    private const uint Jbd2Csum64Bit = 0x2;     // s_feature_incompat
    private const uint Jbd2CsumV3 = 0x10;

    // Path reconstruction (amend #11): chain walk to ext4 root inode 2, bounded against cycles/corruption.
    private const long RootExt4Inode = 2;
    private const int ChainDepthCap = 64;
    private const int LiveDirVisitCap = 200_000;

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Linux)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "ext4 deleted-file recovery was skipped: this is not a Linux computer. Empty result set, no error.");
            return Array.Empty<Fact>();
        }
        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "ext4 deleted-file recovery was skipped: it needs root access. Raw block-device access needs root and this process is " +
                "unprivileged. Re-run elevated to recover deleted ext4 inodes from the jbd2 journal. Only the " +
                "trash tier ran.");
            return Array.Empty<Fact>();
        }

        var device = ResolveBlockDevice(context.TargetPath, out var fsType);
        if (device is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"ext4 recovery found no disk for the target. Could not resolve a block device for target '{context.TargetPath}'. Point " +
                "--target at the ext4 block device (e.g. /dev/sda1) or a path on a mounted ext4 volume. Skipped.");
            return Array.Empty<Fact>();
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"ext4 recovery is reading the disk directly, read-only. Opening raw block device '{device}' (read-only). Raw reads bypass the FS layer — " +
            "they do not update atime/mtime/ctime (satisfied). No write is ever issued to the device.");

        var facts = new List<Fact>();
        try
        {
            using var dev = new FileStream(device, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            RecoverFromJournal(moduleId, dev, context, facts, fsType, ct);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"ext4 recovery could not finish reading the disk. Raw device read failed ({ex.GetType().Name}: {ex.Message}) — partial or empty " +
                "result. Other tiers unaffected.");
        }
        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    // ---- orchestration: superblock → journal inode → walk transactions → recover deleted inodes -----

    private static void RecoverFromJournal(string moduleId, Stream dev, CollectionContext context, List<Fact> facts, string? fsType, CancellationToken ct)
    {
        var sbBytes = ReadAt(dev, 1024, 1024);
        var geo = sbBytes is null ? null : ParseSuperblock(sbBytes);
        if (geo is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, DescribeSuperblockFailure(sbBytes, fsType));
            return;
        }
        var g = geo.Value;

        // Group descriptors → per-group inode-table start block, to recognise journaled inode-table blocks.
        var inodeTables = ReadInodeTableBlocks(dev, g);
        int inodesPerBlock = g.BlockSize / g.InodeSize;
        int inodeTableBlocksPerGroup = (int)(((long)g.InodesPerGroup + inodesPerBlock - 1) / inodesPerBlock);

        // The journal is inode g.JournalInum (usually 8); read its bytes via its extent tree.
        var journalInodeBytes = ReadInode(dev, g, inodeTables, g.JournalInum);
        var journalInode = journalInodeBytes is null ? null : ParseInode(journalInodeBytes);
        if (journalInode is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, "ext4 recovery skipped the file-system journal because it could not be read. The journal inode is unreadable.");
            return;
        }
        var journalBlocks = ReadExtentPhysicalBlocks(dev, g, journalInode.RawIBlock, maxBlocks: 2_000_000);

        // jbd2 feature flags live in the journal superblock (journal logical block 0).
        var jsb = journalBlocks.Count > 0 ? ReadBlock(dev, g, journalBlocks[0]) : null;
        bool is64 = false, csumV3 = false;
        if (jsb is not null && jsb.Length >= 0x2C && BinaryPrimitives.ReadUInt32BigEndian(jsb) == Jbd2Magic)
        {
            uint feat = BinaryPrimitives.ReadUInt32BigEndian(jsb.AsSpan(0x28));
            is64 = (feat & Jbd2Csum64Bit) != 0;
            csumV3 = (feat & Jbd2CsumV3) != 0;
        }

        // child inode -> (name, parent dir inode); parent is null when the owning dir block's "." wasn't seen.
        var childLinks = new Dictionary<long, (string Name, long? Parent)>();
        // dir inode -> EVERY ".." self-reference sighting, with the transaction that wrote it. A history,
        // not one value, for the same reason the leaf name needs one: ext4 reuses DIRECTORY inode numbers
        // too, so "this dir's parent" is only true as of a given transaction (see ResolveDirectoryLinksAt).
        var dirParentHistory = new Dictionary<long, List<(long Parent, uint Seq)>>();
        var deleted = new Dictionary<long, Ext4Inode>();  // inode → recovered deleted inode
        // inode -> every DISTINCT candidate name seen for it (rec_len chain AND slack, neither trusted
        // over the other), each with the file_type its dirent carried and the dir it was found in — the
        // pool §3's inode-reuse corroboration resolves before a name is ever reported.
        var slackCandidates = new Dictionary<long, List<NameSighting>>();
        // jbd2 is a CIRCULAR log, and this walk visits blocks in PHYSICAL order, which interleaves old and
        // new transactions arbitrarily. Every dictionary above therefore has to resolve by transaction
        // sequence, not by arrival: first-wins kept whichever copy sat physically earlier in the ring.
        // Measured cost of getting this wrong, on 5 inode-level ground truths: all 5 were named after the
        // PREVIOUS tenant of their inode number (dpkg temp files) and reported at complete_live_matched
        // confidence — five confidently wrong paths, which is worse than five blanks.
        var childLinksSeq = new Dictionary<long, uint>();
        var deletedSeq = new Dictionary<long, uint>();
        long rejectedSlots = 0;                           // dtime set, but structurally not an inode
        long descriptors = 0, dataBlocksRead = 0;         // journal coverage — a starved walk is invisible without it
        uint maxSeqSeen = 0;
        var journal = new JournalWindow(dev, g, journalBlocks);

        // Walk the journal. A descriptor block's tags each map to the NEXT journal data blocks in order.
        for (int j = 1; j < journalBlocks.Count && facts.Count < FactCap; j++)
        {
            ct.ThrowIfCancellationRequested();
            var blk = journal.Get(j);
            if (blk is null || blk.Length < 12 || BinaryPrimitives.ReadUInt32BigEndian(blk) != Jbd2Magic)
                continue;
            if (BinaryPrimitives.ReadUInt32BigEndian(blk.AsSpan(4)) != Jbd2Descriptor)
                continue;

            var tags = ParseDescriptorTags(blk, g.BlockSize, is64, csumV3);
            descriptors++;
            uint seq = BinaryPrimitives.ReadUInt32BigEndian(blk.AsSpan(8)); // jbd2 h_sequence — transaction order
            if (seq > maxSeqSeen) maxSeqSeen = seq;
            // firstData is hoisted OUT of the tag loop on purpose. It used to read `j + 1 + t` while the
            // loop body also assigned `j = dataIdx`, so each iteration recomputed the base from the value
            // the previous one had just written — dataIdx grew as J + t(t+3)/2 + 1, quadratically. Two
            // consequences, both silent: every tag past the first was paired with the WRONG journal block
            // (its fs-block number came from the tag, its bytes from somewhere else), and one 250-tag
            // descriptor advanced j by ~31,000 blocks, so the walk left 99.9% of a 512 MB journal unread.
            int firstData = j + 1;
            for (int t = 0; t < tags.Count; t++)
            {
                int dataIdx = firstData + t;
                if (dataIdx >= journalBlocks.Count)
                    break;
                var data = journal.Get(dataIdx);
                if (data is null)
                    continue;
                long fsBlock = tags[t].FsBlock;

                if (TryInodeTableGroup(fsBlock, inodeTables, inodeTableBlocksPerGroup, g, out int group, out int blockInTable))
                {
                    long baseIno = (long)group * g.InodesPerGroup + (long)blockInTable * inodesPerBlock + 1;
                    for (int k = 0; k < inodesPerBlock; k++)
                    {
                        var inode = ParseInode(data.AsSpan(k * g.InodeSize, g.InodeSize));
                        if (inode is null)
                            continue;
                        if (inode.IsDeleted)
                        {
                            long ino2 = baseIno + k;
                            if (!deletedSeq.TryGetValue(ino2, out var prev) || seq >= prev)
                            {
                                deleted[ino2] = inode;
                                deletedSeq[ino2] = seq;
                            }
                        }
                        else if (inode.Dtime != 0)
                        {
                            rejectedSlots++; // dtime set but the slot is fill/garbage, not an inode
                        }
                    }
                }
                else
                {
                    // Not an inode table → maybe a directory block; harvest child links + the "." / ".." self-reference.
                    var entries = ParseDirBlock(data, g.BlockSize);
                    long? selfIno = FindSelfIno(entries);
                    if (selfIno is long self)
                        foreach (var (ino, name, _) in entries)
                            if (name == "..") { AddDirParentSighting(dirParentHistory, self, ino, seq); break; }
                    foreach (var (ino, name, _) in entries)
                        if (ino > 0 && name is not ("." or "..")
                            && (!childLinksSeq.TryGetValue(ino, out var cls) || seq >= cls))
                        {
                            childLinks[ino] = (name, selfIno);
                            childLinksSeq[ino] = seq;
                        }

                    // Slack scan: byte-offsets the live rec_len chain steps over. ext4 unlink splices a
                    // dirent out by extending the PREVIOUS entry's rec_len over it rather than zeroing
                    // it, so the freed name+inode survive as slack the chain walk above never visits.
                    var slackEntries = ParseDirBlockSlack(data, g.InodesCount);
                    long? slackSelfIno = FindSelfIno(slackEntries);

                    // One candidate pool per inode — the chain-walk's own "live at journal time" names
                    // are just as subject to inode-reuse risk as a slack find (neither has had a
                    // corroboration check applied before now either), so both feed the same pool (§3).
                    foreach (var (ino, name, fileType) in entries)
                        if (ino > 0 && name is not ("." or ".."))
                            AddSlackCandidate(slackCandidates, ino, name, fileType, selfIno, seq, live: true);
                    foreach (var (ino, name, fileType) in slackEntries)
                        if (ino > 0 && name is not ("." or ".."))
                            AddSlackCandidate(slackCandidates, ino, name, fileType, slackSelfIno, seq, live: false);
                }
                dataBlocksRead++;
            }
            // Advance once, past the whole run of data blocks this descriptor covered — the outer for's
            // j++ then lands on the block after them.
            j = Math.Min(firstData + tags.Count - 1, journalBlocks.Count - 1);
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"The ext4 journal was read for deleted files. Walked {dataBlocksRead:N0} journaled data block(s) across {descriptors:N0} " +
            $"descriptor block(s), of {journalBlocks.Count:N0} block(s) in the journal " +
            $"({(journalBlocks.Count > 0 ? 100.0 * dataBlocksRead / journalBlocks.Count : 0):F1}% coverage) — " +
            "stated since a walk that silently abandons the journal early looks exactly like a volume " +
            "with few deletions, and once did: a quadratic index bug left ~0.1% of a 512 MB journal read " +
            "while every count below still looked plausible. " +
            $"{deleted.Count} deleted inode(s) recovered from the jbd2 journal; " +
            $"{rejectedSlots} journaled inode slot(s) carried a non-zero i_dtime but were rejected as " +
            "erased/fill rather than reported — an all-ones or partially-overwritten inode-table block " +
            "yields S_IFMT 0xF000 (not a POSIX file type), links_count 65535 and a negative i_size, and " +
            "reporting those would fabricate deleted files that never existed. Accepted only slots with " +
            "a legal file type, links_count 0, a non-negative size and a dtime that is neither 0 nor " +
            "0xFFFFFFFF. Filenames and full paths are re-linked by inode number from journaled directory " +
            "blocks and are best-effort: ext4 reuses inode numbers, so any component (name or directory) " +
            "may belong to an earlier tenant of that inode/slot — this risk compounds across a path's " +
            "components, so treat path_confidence as the reliability signal, not the path string alone.");

        // Resolve slack-only candidates BEFORE the chain walk, so a slack-recovered name gets exactly
        // the same chain-walk + live-tree completion as a name the rec_len chain found on its own —
        // additive to childLinks, never a parallel path (Phase 2 step 4).
        long chainNamedCount = deleted.Keys.Count(childLinks.ContainsKey);
        long nSlackResolved = 0, nSlackRejectedByType = 0, nCollisionsRaw = 0, nCollisionsCorroborated = 0;
        var ambiguousNames = new Dictionary<long, List<string>>();
        foreach (var ino in deleted.Keys)
        {
            if (!slackCandidates.TryGetValue(ino, out var candidates))
                continue;
            if (candidates.Select(c => c.Name).Distinct().Count() >= 2)
                nCollisionsRaw++;
            // Deliberately NOT skipped when childLinks already holds a name: the pool is a superset of
            // what the rec_len chain found, and a chain-walk name has had no corroboration applied to it
            // either. Skipping these is exactly how five stale dpkg names survived to be reported.
            var resolved = ResolveSlackCandidates(candidates, deleted[ino].Mode, deletedSeq[ino]);
            nSlackRejectedByType += resolved.RejectedByType;
            switch (resolved.Kind)
            {
                case SlackResolution.Single:
                    childLinks[ino] = (resolved.Name!, resolved.Parent);
                    childLinksSeq[ino] = deletedSeq[ino];
                    nSlackResolved++;
                    break;
                case SlackResolution.None:
                    childLinks.Remove(ino); // every candidate was contradicted — a blank beats a wrong name
                    break;
                case SlackResolution.Ambiguous:
                    ambiguousNames[ino] = resolved.Candidates.ToList();
                    childLinks.Remove(ino); // never let one of several candidates stand as "the" name
                    nCollisionsCorroborated++;
                    break;
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Some deleted file names were recovered from leftover directory space. Slack-carved filenames: of {deleted.Count} deleted inode(s), {chainNamedCount} already had " +
            "a name from the live rec_len directory-entry chain; a further " +
            $"{nSlackResolved} were named only by byte-scanning directory-block slack for dirents the live " +
            "chain walk steps over (ext4 unlink splices a dirent out by extending the previous entry's " +
            $"rec_len over it, not by zeroing it — the freed name+inode survive as slack). {nSlackRejectedByType} " +
            "candidate(s) were rejected by inode-reuse corroboration: either the dirent's file_type disagreed " +
            "with the recovered inode's own S_IFMT, or the name was still chained live in its directory in a " +
            "transaction after the one recording this inode as deleted — both mechanical evidence the name " +
            "belongs to a different tenant of that inode number, since ext4 reuses them. That second gate is " +
            "applied to live sightings only: a slack carve's transaction is merely an upper bound on a dead " +
            "dirent's age, so a live sighting outranks a slack one regardless of which block looks newer — " +
            "without that asymmetry a stale carve from a high-churn directory (podman overlay, dpkg staging) " +
            "launders itself into the newest-looking evidence on the volume and lands a wrong directory " +
            $"mid-path. {nCollisionsRaw} inode(s) had two or more " +
            $"distinct candidate names before corroboration; {nCollisionsCorroborated} of those still had two " +
            "or more surviving names after the file_type check and were reported as " +
            "path_confidence=name_ambiguous (file_name and full_path left null — never guessed) rather than " +
            "one name picked arbitrarily. A transaction-adjacency tiebreaker for these collisions is deferred " +
            "pending this measured rate.");

        // Every inode the chain walk can ever visit as a path COMPONENT: something's parent, or something
        // that recorded a "..". Only these need directory-name resolution, which keeps the per-leaf views
        // below small (a few hundred entries) rather than one per named inode on the volume.
        var dirInodes = new HashSet<long>(dirParentHistory.Keys);
        foreach (var sightings in dirParentHistory.Values)
            foreach (var s in sightings) dirInodes.Add(s.Parent);
        foreach (var list in slackCandidates.Values)
            foreach (var c in list) if (c.Parent is long dp) dirInodes.Add(dp);
        var dirCandidates = new Dictionary<long, List<NameSighting>>();
        foreach (var d in dirInodes)
            if (slackCandidates.TryGetValue(d, out var pool)) dirCandidates[d] = pool;

        // Chain-walk each deleted inode's parent links (journal-only) to ext4 root, capped against cycles/corruption.
        // The walk is handed a view of the directory tree AS OF THIS FILE'S OWN DELETE TRANSACTION, not the
        // journal's final state: a directory inode reused after this file was deleted carries a name and a
        // ".." belonging to its NEXT tenant, and splicing those into the path yields a confidently wrong
        // location at complete_journal confidence — the same inode-reuse defect the leaf name gate catches,
        // one level up, and invisible to HasImpossibleIntermediate whenever the wrong name is also a
        // real live directory. Memoised by transaction, since files deleted together share a view.
        var chains = new Dictionary<long, ChainResult>();
        var dirViews = new Dictionary<uint, (Dictionary<long, (string Name, long? Parent)> Links, Dictionary<long, long> Parents)>();
        long nComponentsNamed = 0;                        // path components the JOURNAL named, not the live tree
        var dirInodesNamed = new HashSet<long>();
        foreach (var ino in deleted.Keys)
            if (childLinks.TryGetValue(ino, out var link) && link.Parent is long p)
            {
                uint at = deletedSeq[ino];
                if (!dirViews.TryGetValue(at, out var view))
                    dirViews[at] = view = ResolveDirectoryLinksAt(at, dirCandidates, dirParentHistory);
                var chain = WalkJournalChain(RootExt4Inode, p, link.Name, view.Parents, view.Links);
                chains[ino] = chain;
                // Parts is [components..., leaf], plus a leading "?" when the walk stopped short. Count what
                // the journal actually NAMED. Measured on purpose: "every chain needed the live tree" is true
                // on any host (reaching inode 2 needs /home and /home/<user>, rarely in a recent journal
                // window) and so cannot tell a working component resolver from one silently returning
                // nothing — the live-tree completion covers for both identically.
                nComponentsNamed += chain.Parts.Count - 1 - (chain.Complete ? 0 : 1);
            }
        foreach (var v in dirViews.Values)
            foreach (var d in v.Links.Keys) dirInodesNamed.Add(d);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Folder names for deleted files were matched to the time of each deletion. Each deleted file's ancestor directory names were resolved as of that " +
            "FILE'S own delete transaction, under the same two inode-reuse gates as its filename — a " +
            "component dirent must carry file_type=FT_DIR (or an unset type) and must not have been " +
            "committed after the delete, and a directory inode with two or more surviving names at its " +
            "newest qualifying transaction resolves to none. Stated since the alternative (the journal's " +
            "final view of the directory tree) silently splices a reused directory inode's next tenant " +
            $"into the middle of an otherwise complete path. Of {dirCandidates.Count:N0} directory inode(s) " +
            $"carrying at least one candidate name in the journal, {dirInodesNamed.Count:N0} resolved to a " +
            $"corroborated name, and those named {nComponentsNamed:N0} path component(s) across " +
            $"{chains.Count:N0} chain(s) from journal evidence alone; the remainder are left '?' for the " +
            "live-filesystem cross-reference below. Both counts are stated since 'the live tree completed " +
            "the path' looks identical whether this stage named components correctly or named none at all — " +
            "reaching root needs /home and /home/<user>, which a recent journal window rarely holds, so " +
            "chain completeness alone cannot show this stage is working.");

        // Directories where the journal chain ran dry — resolve these against the live mounted tree, if any.
        var wanted = new HashSet<long>(chains.Values.Where(c => !c.Complete && c.StuckAt.HasValue).Select(c => c.StuckAt!.Value));
        bool liveTreeAttempted = wanted.Count > 0;
        var liveMatches = liveTreeAttempted
            ? ResolveDirectoriesAgainstLiveTree(context, moduleId, wanted)
            : new Dictionary<long, List<string>>();

        int nJournal = 0, nLiveMatched = 0, nLiveExistsNow = 0, nPartial = 0, nNameOnly = 0, nNone = 0, nRejected = 0, nAmbiguous = 0;
        // L5-R1 (measured 2026-09-13: 4,189 of 5,483 rows, 76%): a row with path_confidence=none named
        // NOTHING — no file_name, no full_path, only an inode number — so it answers none of CLAUDE.md
        // §4C's who/what/when/where/why and §1a's "only surviving evidence of a user object" exception
        // cannot apply to a row that names no object. Hard-excluded per-row below; tallied here instead
        // so the bulk-deletion signal (itself anti-forensic evidence) survives as one summary fact.
        long noneDropped = 0, noneDirs = 0, noneFiles = 0, noneSymlinks = 0;
        uint? noneEarliestDtime = null, noneLatestDtime = null;

        // L-DPKG-STAGING: loaded ONCE, outside the per-inode loop. dpkg.log is LOCAL time (a trap for
        // the examiner's own machine's zone) — resolved from the TARGET's /etc/localtime, never the
        // scanning host's. Unresolvable => drop nothing (never guess at an offset).
        var dpkgTimestampsUtc = LoadDpkgLogTimestampsUtc(out var dpkgTimezoneResolved);
        long dpkgStagingDropped = 0;

        foreach (var (ino, inode) in deleted)
        {
            if (facts.Count >= FactCap) break;
            childLinks.TryGetValue(ino, out var link);

            // L-DPKG-STAGING: the name describes what the OBJECT IS (dpkg's own atomic-write/control
            // naming); the nearby dpkg.log transaction corroborates the ACTOR was dpkg itself, not a
            // suspect naming a file the same way outside any package operation.
            if (dpkgTimezoneResolved && IsDpkgStagingOrControlName(link.Name)
                && HasNearbyDpkgTransaction(dpkgTimestampsUtc, inode.Dtime))
            {
                dpkgStagingDropped++;
                continue;
            }

            string? fullPath, confidence, note, existsNow, nameCandidates = null;
            if (ambiguousNames.TryGetValue(ino, out var candidateNames))
            {
                fullPath = null;
                confidence = "name_ambiguous";
                note = "multiple distinct names survived inode-reuse corroboration for this inode's directory " +
                    "slack — ext4 reuses inode numbers, so picking one would risk fabricating a path; neither " +
                    "file_name nor full_path is reported, see name_candidates for the full list";
                existsNow = null;
                nameCandidates = string.Join("; ", candidateNames);
            }
            else
            {
                (fullPath, confidence, note, existsNow) = ComputePath(ino, childLinks, chains, liveMatches, liveTreeAttempted);
            }
            if (confidence == "none")
            {
                nNone++;
                noneDropped++;
                if (inode.Dtime != 0)
                {
                    if (noneEarliestDtime is null || inode.Dtime < noneEarliestDtime) noneEarliestDtime = inode.Dtime;
                    if (noneLatestDtime is null || inode.Dtime > noneLatestDtime) noneLatestDtime = inode.Dtime;
                }
                switch (CategorizeForUnnamedDeletionSummary(inode))
                {
                    case "directory": noneDirs++; break;
                    case "symlink": noneSymlinks++; break;
                    default: noneFiles++; break;
                }
                continue; // never becomes its own row — see the consolidated summary fact below
            }
            switch (confidence)
            {
                case "complete_journal": nJournal++; break;
                case "complete_live_matched": nLiveMatched++; if (existsNow == "true") nLiveExistsNow++; break;
                case "partial": nPartial++; break;
                case "name_only": nNameOnly++; break;
                case "rejected_impossible": nRejected++; break;
                case "name_ambiguous": nAmbiguous++; break;
            }
            facts.Add(ToFact(moduleId, ino, link.Name, inode, fullPath, confidence, note, existsNow, nameCandidates));
        }

        // One consolidated row replaces every dropped path_confidence=none inode — mass deletion is
        // itself evidence even when not one of the deleted names survived (CLAUDE.md §2a).
        if (noneDropped > 0)
            facts.Add(BuildUnnamedDeletionSummaryFact(moduleId, noneDropped, noneEarliestDtime, noneLatestDtime, noneDirs, noneFiles, noneSymlinks));

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {noneDropped:N0} deleted files with no name or path were excluded. Of {deleted.Count:N0} recovered inode(s), these had no filename or path (inode number only) and were excluded at collection, so they are not in facts.json as individual rows. " +
            $"One summary artifact replaces them (directories_deleted={noneDirs:N0}, files_deleted={noneFiles:N0}, symlinks_deleted={noneSymlinks:N0}, " +
            $"deletion window {UnixIso(noneEarliestDtime ?? 0) ?? "n/a"} .. {UnixIso(noneLatestDtime ?? 0) ?? "n/a"}).");

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Folder paths were rebuilt for deleted files. Of {deleted.Count} recovered inode(s) — {nJournal} reached ext4 root from " +
            $"journal evidence alone (path_confidence=complete_journal); {nLiveMatched} were completed by " +
            $"matching a directory inode number against the live filesystem (path_confidence=complete_live_matched) " +
            $"— of those, {nLiveExistsNow} full paths currently exist on disk right now, which this build cannot " +
            "distinguish from a coincidental inode-reuse mismatch (ext4 reuses inode numbers; a live-tree match " +
            "proves only 'this is who holds that inode now', not who held it at deletion time) — treat every " +
            $"complete_live_matched path as a lead to verify, not a proven location. {nPartial} partial (chain " +
            $"broke, unknown component marked '?'); {nNameOnly} name only (no parent); {nNone} inode only (no " +
            "name; excluded individually and folded into the one bulk-deletion summary artifact above); " +
            $"{nAmbiguous} name_ambiguous (two or more corroborated names, neither reported — see the " +
            $"slack-carving disclosure above); {nRejected} rejected as structurally impossible (an assembled " +
            "path had a live filesystem entry that is not a directory sitting where a directory was required " +
            $"— never reported as a path). Chain walk to ext4 root inode {RootExt4Inode} capped at " +
            $"{ChainDepthCap} directory levels and guarded against cycles in a corrupt '..' chain.");

        if (!dpkgTimezoneResolved)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: package-manager temporary files were not filtered out. L-DPKG-STAGING (dpkg atomic-write staging/control file exclusion) did not run — the " +
                "target's own timezone could not be resolved from /etc/localtime (dpkg.log timestamps are local " +
                "time and must be converted using the target's zone, never the examiner's) — nothing was " +
                "excluded by this rule this run.");
        else if (dpkgStagingDropped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {dpkgStagingDropped:N0} package-manager temporary files were excluded. dpkg atomic-write staging/control-file deletion(s) were " +
                "excluded at collection — the recovered name matches dpkg's own atomic-write suffix " +
                "('.dpkg-tmp'/'.dpkg-new'/'.dpkg-old'/'.dpkg-dist') or a dpkg-deb control-member name, and the " +
                "deletion falls within ±120s of a dpkg.log transaction (converted from the target's own local " +
                "timezone). The name describes what the object is; the transaction corroborates the actor was " +
                "dpkg itself, not a user naming a file the same way outside any package operation, which is " +
                "why an uncorroborated staging/control-named deletion is kept, not excluded.");

        // L-DEL-BURST: run AFTER L-DPKG-STAGING so the corrected (uncorroborated) staging rows that
        // survive above are eligible to chain into a burst too. Removes nothing -- only collapses a
        // long chain of name_only rows into one row carrying every name.
        var burstAggregated = AggregateDeletionBursts(facts, moduleId, out var burstAbsorbed, out var burstRows);
        if (burstAbsorbed > 0)
        {
            facts.Clear();
            facts.AddRange(burstAggregated);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {burstAbsorbed:N0} deleted-file rows were combined into {burstRows:N0} summary rows. The name_only row(s) were not individually removed but collapsed into " +
                $"{burstRows:N0} burst summary row(s) (a chain of 20 or more name_only deletions with gaps of 5s " +
                "or less between them is one bulk-deletion act, e.g. 'rm -rf', not one row per name) — every " +
                "recovered name is preserved in the summary row's 'names' field, and count/first_deleted_utc/" +
                "last_deleted_utc/directories_deleted/files_deleted/symlinks_deleted describe the burst. A " +
                "shorter run of name_only rows (fewer than 20, or gaps over 5s) is untouched.");
        }
    }

    private static long? FindSelfIno(IReadOnlyList<(long Inode, string Name, byte FileType)> entries)
    {
        foreach (var (ino, name, _) in entries)
            if (name == ".") return ino;
        return null;
    }

    /// <summary>Add one candidate (name, file_type, containing-dir inode) to inode <paramref name="ino"/>'s
    /// pool, deduped by name — a name seen twice (e.g. both the chain walk and the slack scan found the
    /// same live entry) is one candidate, not two, so collision counts reflect DISTINCT names only.</summary>
    private static void AddSlackCandidate(Dictionary<long, List<NameSighting>> pool,
        long ino, string name, byte fileType, long? parent, uint seq, bool live)
    {
        if (!pool.TryGetValue(ino, out var list))
            pool[ino] = list = new List<NameSighting>();
        var sighting = new NameSighting(name, fileType, parent, seq, live);
        int at = list.FindIndex(c => c.Name == name);
        // Same name seen again: keep the STRONGER sighting — live outranks slack outright, and only then
        // does the newer transaction win. A live sighting downgraded to a slack one would lose the very
        // evidence that lets this name beat a stale carve of some earlier tenant's.
        if (at < 0)
            list.Add(sighting);
        else if (Outranks(sighting, list[at]))
            list[at] = sighting;
    }

    /// <summary>Record one ".." sighting for a directory inode, deduped by (parent, transaction).</summary>
    private static void AddDirParentSighting(Dictionary<long, List<(long Parent, uint Seq)>> history,
        long dirIno, long parentIno, uint seq)
    {
        if (!history.TryGetValue(dirIno, out var list))
            history[dirIno] = list = new List<(long, uint)>();
        if (!list.Contains((parentIno, seq)))
            list.Add((parentIno, seq));
    }

    private const ushort SIfDir = 0x4000;

    /// <summary>Build the view of the journaled directory tree as it stood at transaction
    /// <paramref name="atSeq"/> — the input <see cref="WalkJournalChain"/> assembles path COMPONENTS from.
    /// A component is held to exactly the same inode-reuse corroboration as a leaf filename, by calling the
    /// same <see cref="ResolveSlackCandidates"/>: the dirent must be directory-shaped (S_IFDIR, so
    /// file_type FT_DIR or unset), must not post-date <paramref name="atSeq"/>, newest qualifying sighting
    /// wins, and a tie at that newest transaction resolves to NO name — the walk then marks the component
    /// '?' and the fact degrades to partial, which is the honest outcome. Without this, components came
    /// from the journal's FINAL state and a directory inode reused after the file's deletion put its next
    /// tenant's name mid-path at complete_journal confidence. Pure and unit-tested.</summary>
    internal static (Dictionary<long, (string Name, long? Parent)> Links, Dictionary<long, long> Parents) ResolveDirectoryLinksAt(
        uint atSeq,
        IReadOnlyDictionary<long, List<NameSighting>> dirCandidates,
        IReadOnlyDictionary<long, List<(long Parent, uint Seq)>> dirParentHistory)
    {
        var links = new Dictionary<long, (string Name, long? Parent)>();
        foreach (var (dirIno, pool) in dirCandidates)
        {
            var r = ResolveSlackCandidates(pool, SIfDir, atSeq);
            if (r.Kind == SlackResolution.Single)
                links[dirIno] = (r.Name!, r.Parent);
        }

        var parents = new Dictionary<long, long>();
        foreach (var (dirIno, sightings) in dirParentHistory)
        {
            long? best = null; uint bestSeq = 0; bool tie = false;
            foreach (var (parent, seq) in sightings)
            {
                if (seq > atSeq) continue;                      // a ".." written after the delete is the next tenant's
                if (best is null || seq > bestSeq) { best = parent; bestSeq = seq; tie = false; }
                else if (seq == bestSeq && parent != best) tie = true;
            }
            if (best is long b && !tie)
                parents[dirIno] = b;                            // a tie at the newest transaction resolves to none
        }
        return (links, parents);
    }

    /// <summary>One sighting of a name for an inode number, and how much that sighting is worth.
    /// <paramref name="Live"/> separates the two kinds, and the distinction is the whole ballgame: a LIVE
    /// sighting came off the directory's rec_len entry chain, so the name was genuinely linked in that
    /// directory as of transaction <paramref name="Seq"/>. A SLACK sighting was byte-carved out of freed
    /// space, so <paramref name="Seq"/> is only an UPPER BOUND — the block was written then, but the dead
    /// dirent inside it may be arbitrarily older. Ranking the two as equals is what put a podman overlay
    /// directory's stale 'l2' (slack, in a block journaled seconds ago) ahead of the genuine live 'alpha'
    /// (live, journaled earlier) and asserted /home/priyanshu/fsrecov/l2/... on a real host.</summary>
    internal readonly record struct NameSighting(string Name, byte FileType, long? Parent, uint Seq, bool Live);

    internal readonly record struct ChainResult(List<string> Parts, bool Complete, string? Reason, long? StuckAt);

    /// <summary>Walk journal-derived parent links from a file's parent dir to <paramref name="rootIno"/>,
    /// assembling path components. Stops on a cycle/unknown link/depth cap, marking the unresolved prefix
    /// "?", never fabricating. rootIno is a parameter (not the ext4 constant) so XfsDeletedCollector can
    /// reuse this same walk against its own (superblock-reported) root inode.</summary>
    internal static ChainResult WalkJournalChain(long rootIno, long startParent, string leafName,
        Dictionary<long, long> dirParent, Dictionary<long, (string Name, long? Parent)> childLinks)
    {
        var parts = new List<string> { leafName };
        var visited = new HashSet<long>();
        long cur = startParent;
        for (int i = 0; i < ChainDepthCap; i++)
        {
            if (cur == rootIno)
                return new ChainResult(parts, true, null, null);
            if (!visited.Add(cur))
            {
                parts.Insert(0, "?");
                return new ChainResult(parts, false, "cycle detected in the '..' parent chain", null);
            }
            if (!childLinks.TryGetValue(cur, out var link))
            {
                parts.Insert(0, "?");
                return new ChainResult(parts, false, "directory name not found in the journal", cur);
            }
            parts.Insert(0, link.Name);
            long? parent = dirParent.TryGetValue(cur, out var dp) ? dp : link.Parent;
            if (parent is null)
            {
                parts.Insert(0, "?");
                return new ChainResult(parts, false, "parent directory not found in the journal", cur);
            }
            cur = parent.Value;
        }
        parts.Insert(0, "?");
        return new ChainResult(parts, false, "depth cap reached before ext4 root", cur);
    }

    /// <summary>Assemble one deleted inode's path from its journal chain, completing against the live
    /// tree when the chain ran dry. A live-tree match is by inode NUMBER only — it names whoever holds
    /// that inode NOW, which ext4's inode reuse means may not be who held it at deletion time, so that
    /// tier is never called "complete" outright and always carries the caveat + path_exists_now.</summary>
    private static (string? FullPath, string Confidence, string? Note, string? ExistsNow) ComputePath(
        long ino, Dictionary<long, (string Name, long? Parent)> childLinks,
        Dictionary<long, ChainResult> chains, Dictionary<long, List<string>> liveMatches, bool liveTreeAttempted)
    {
        if (!childLinks.TryGetValue(ino, out var link))
            return (null, "none", null, null);
        if (link.Parent is null)
            return (null, "name_only",
                "the filename was recovered, but the directory block carrying it held no '.' self-reference, " +
                "so which directory the name lived in is unknown and no path can be assembled. This is the " +
                "normal outcome for a name recovered from an htree (hash-indexed) directory: ext4 keeps " +
                "'.' and '..' only in such a directory's root block, and the leaf blocks that hold the actual " +
                "entries carry no self-reference at all. The name itself is evidence and is reported; the " +
                "location is not guessed", null);
        if (!chains.TryGetValue(ino, out var chain))
            return (null, "name_only",
                "the filename and its immediate parent directory inode were recovered, but no parent chain " +
                "was assembled for this inode, so no path is reported rather than a partial guess", null);

        if (chain.Complete)
        {
            if (HasImpossibleIntermediate("", chain.Parts))
                return (null, "rejected_impossible",
                    "journal-only chain assembled a path where a live filesystem entry sits where a directory " +
                    "was required and is not a directory — the chain mixes mismatched links (probably inode reuse) " +
                    "and is structurally impossible; not reported as a path", null);
            var path = "/" + string.Join('/', chain.Parts);
            return (path, "complete_journal", "source: ext4 jbd2 journal chain to root", ExistsFlag(path));
        }

        if (chain.StuckAt is long stuck && liveMatches.TryGetValue(stuck, out var candidates))
        {
            var distinct = candidates.Distinct().ToList();
            if (distinct.Count == 1)
            {
                var suffix = chain.Parts.Skip(1).ToList(); // drop the "?" placeholder now that it's resolved
                if (HasImpossibleIntermediate(distinct[0], suffix))
                    return (null, "rejected_impossible",
                        $"live-tree match at directory inode {stuck} -> '{distinct[0]}' produced a path where a " +
                        "live filesystem entry sits where a directory was required and is not a directory — " +
                        "structurally impossible; not reported as a path", null);
                var path = distinct[0].TrimEnd('/') + "/" + string.Join('/', suffix);
                var existsNow = ExistsFlag(path);
                var note = $"source: journal chain + live-filesystem cross-reference (directory inode {stuck} -> " +
                    $"'{distinct[0]}') — matched by current inode occupant, not independently verified: ext4 " +
                    "reuses inode numbers, so this directory link is either the genuine former parent or a " +
                    "coincidental reuse, and this build cannot tell which. " + (existsNow == "true"
                        ? "The full path currently exists on disk: either the deleted file was replaced by a " +
                          "newer file at the same path (common for rewrite-in-place state files), or the inode " +
                          "was reused and this name/path pairing is simply wrong — do not assume the file at " +
                          "this path today is the one that was deleted."
                        : "The full path does not currently exist, which matches (but does not prove) " +
                          "a genuine deletion at this location.");
                return (path, "complete_live_matched", note, existsNow);
            }
            return ("/" + string.Join('/', chain.Parts), "partial",
                $"{chain.Reason}; directory inode {stuck} is ambiguous on the live filesystem " +
                $"({distinct.Count} matching paths: {string.Join(", ", distinct)}) — not resolved, to avoid guessing",
                null);
        }

        var note2 = liveTreeAttempted
            ? $"{chain.Reason}; not found on the live filesystem either (may itself be deleted, or outside the scan bound/cap)"
            : $"{chain.Reason}; live-filesystem completion unavailable for this run (see tier disclosure)";
        return ("/" + string.Join('/', chain.Parts), "partial", note2, null);
    }

    /// <summary>True if any component before the leaf, walked from knownGoodPrefix (empty = root), is a
    /// live filesystem entry that exists and is NOT a directory — mechanically proves the chain is wrong.</summary>
    internal static bool HasImpossibleIntermediate(string knownGoodPrefix, IReadOnlyList<string> parts)
    {
        var cur = knownGoodPrefix.TrimEnd('/');
        for (int i = 0; i < parts.Count - 1; i++)
        {
            if (parts[i] == "?") return false; // unknown component — can't prove impossibility either way
            cur += "/" + parts[i];
            if (File.Exists(cur)) return true; // occupied by a non-directory — cannot also be a path segment
        }
        return false;
    }

    private static string ExistsFlag(string path) => (File.Exists(path) || Directory.Exists(path)) ? "true" : "false";

    /// <summary>Resolve directory inodes the journal chain couldn't name against the mounted live tree.
    /// Bounded/read-only, skips pseudo-fs and other mounts; unavailable (disclosed) for a raw-device target.</summary>
    private static Dictionary<long, List<string>> ResolveDirectoriesAgainstLiveTree(
        CollectionContext context, string moduleId, HashSet<long> wanted)
    {
        var matches = new Dictionary<long, List<string>>();
        if (context.TargetPath.StartsWith("/dev/", StringComparison.Ordinal))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Folder paths could not be completed from the live file system. --target is a raw device with nothing mounted — live-filesystem path " +
                "completion is unavailable for this run; partial journal chains could not be completed.");
            return matches;
        }
        string root;
        try { root = Path.GetFullPath(context.TargetPath); }
        catch (Exception ex) when (ex is ArgumentException or PathTooLongException) { return matches; }
        if (!Directory.Exists(root))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Folder paths could not be completed from the live file system. Target '{context.TargetPath}' is not a mounted directory — " +
                "live-filesystem path completion skipped.");
            return matches;
        }

        var otherMounts = new HashSet<string>(ParseMountinfo().Select(r => r.MountPoint), StringComparer.Ordinal);
        otherMounts.Remove(root);
        var pseudo = new[] { "/proc", "/sys", "/dev", "/run" };
        var opts = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };

        // Level by level, each level's directories stat'd and listed in parallel: the walk is metadata I/O
        // bound, one syscall pair per directory. Stops once every wanted inode has been found — a directory
        // inode has exactly one path on its own filesystem, and other mounts are not entered.
        var level = new List<string> { root };
        int visited = 0;
        bool capped = false;
        var gate = new object();
        while (level.Count > 0 && matches.Count < wanted.Count)
        {
            if (visited + level.Count > LiveDirVisitCap)
            {
                level = level.Order(StringComparer.Ordinal).Take(LiveDirVisitCap - visited).ToList();
                capped = true;
            }
            visited += level.Count;
            var next = new List<string>();
            Parallel.ForEach(level, new ParallelOptions { MaxDegreeOfParallelism = context.CapWorkers(Math.Max(4, Environment.ProcessorCount * 2)) }, dir =>
            {
                bool hit = TryGetDirInode(dir, out var ino) && wanted.Contains(ino);
                List<string> children;
                try { children = Directory.EnumerateDirectories(dir, "*", opts).ToList(); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { children = new(); }
                children.RemoveAll(child => Array.IndexOf(pseudo, child) >= 0 || otherMounts.Contains(child));
                lock (gate)
                {
                    if (hit)
                    {
                        if (!matches.TryGetValue(ino, out var list)) matches[ino] = list = new List<string>();
                        list.Add(dir);
                    }
                    next.AddRange(children);
                }
            });
            if (capped) break;
            level = next;
        }
        foreach (var list in matches.Values)
            list.Sort(StringComparer.Ordinal);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"The live file system was checked to complete folder paths. The live-filesystem cross-reference visited {visited} director" +
            (visited == 1 ? "y" : "ies") + $" under '{root}' (cap {LiveDirVisitCap})" +
            (capped ? " — cap reached, some directories were not visited and some partial paths may not have completed" : "") + ".");
        return matches;
    }

    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const uint StatxMaskIno = 0x100;

    [DllImport("libc", SetLastError = true)]
    private static extern int statx(int dirfd, string pathname, int flags, uint mask, byte[] buf);

    /// <summary>Read a directory's real inode number via the statx(2) syscall (no managed API exposes
    /// this). Never throws — an unsupported libc/missing symbol just means no live-tree match for that dir.</summary>
    private static bool TryGetDirInode(string path, out long ino)
    {
        ino = 0;
        var buf = new byte[256];
        try
        {
            if (statx(AtFdCwd, path, AtSymlinkNoFollow, StatxMaskIno, buf) != 0)
                return false;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { return false; }
        ino = (long)BitConverter.ToUInt64(buf, 0x20); // stx_ino offset in struct statx (frozen kernel uapi)
        return true;
    }

    /// <summary>L5-R1: how one path_confidence=none inode counts toward the bulk-deletion summary.
    /// Pure and unit-tested — this is the exact rule the production loop calls, not a re-implementation
    /// of it, so a test against this function fails if the real classification ever regresses.</summary>
    internal static string CategorizeForUnnamedDeletionSummary(Ext4Inode inode) =>
        inode.IsDirectory ? "directory" : (inode.Mode & 0xF000) == 0xA000 ? "symlink" : "file"; // 0xA000 = S_IFLNK

    /// <summary>L5-R1: builds the one consolidated fact that replaces every dropped path_confidence=none
    /// row. Pure and unit-tested — the production loop calls this exact function, so a test against its
    /// field mapping fails if the real summary fact ever silently loses or mislabels a field.</summary>
    internal static Fact BuildUnnamedDeletionSummaryFact(string moduleId, long droppedInodeCount,
        uint? earliestDtime, uint? latestDtime, long directoriesDeleted, long filesDeleted, long symlinksDeleted) =>
        new(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["summary_type"] = "bulk_deletion_unnamed",
                ["dropped_inode_count"] = droppedInodeCount.ToString(),
                ["earliest_deleted_time_utc"] = UnixIso(earliestDtime ?? 0),
                ["latest_deleted_time_utc"] = UnixIso(latestDtime ?? 0),
                ["directories_deleted"] = directoriesDeleted.ToString(),
                ["files_deleted"] = filesDeleted.ToString(),
                ["symlinks_deleted"] = symlinksDeleted.ToString(),
                ["note"] = "summarises every deleted ext4 inode this run recovered no filename and no path for " +
                    "(path_confidence=none). Each dropped inode carried no field naming what it was, so no " +
                    "individual row was reported for it — but the volume and time span of the deletion is itself " +
                    "anti-forensic evidence and is preserved here rather than lost with the rows.",
                ["source"] = "ext4 jbd2 journal (pre-delete inode-table snapshot)",
            });

    private static Fact ToFact(string moduleId, long ino, string? name, Ext4Inode inode, string? fullPath, string pathConfidence, string? pathNote, string? pathExistsNow, string? nameCandidates) =>
        new(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["inode"] = ino.ToString(),
                ["file_name"] = name,
                ["full_path"] = fullPath,
                ["path_confidence"] = pathConfidence,
                ["path_note"] = pathNote,
                // Only populated when path_confidence=name_ambiguous — two or more names survived
                // inode-reuse corroboration and neither was picked (plan §3.3); null otherwise.
                ["name_candidates"] = nameCandidates,
                // Only meaningful for complete_journal/complete_live_matched — null when full_path is null.
                ["path_exists_now"] = pathExistsNow,
                ["is_directory"] = inode.IsDirectory ? "true" : "false",
                // Full i_mode, file-type bits included — masking to 0xFFF hid whether the slot was a
                // real file/dir at all, which is the difference between evidence and journal fill.
                ["mode_octal"] = Convert.ToString(inode.Mode, 8),
                ["size_bytes"] = inode.Size.ToString(),
                ["links_count"] = inode.LinksCount.ToString(),
                ["deleted_time_utc"] = UnixIso(inode.Dtime),
                ["modified_utc"] = UnixIso(inode.Mtime),
                ["accessed_utc"] = UnixIso(inode.Atime),
                ["changed_utc"] = UnixIso(inode.Ctime),
                ["extents"] = inode.Extents.Count == 0
                    ? null
                    : string.Join("; ", inode.Extents.Select(e => $"blk {e.Physical} x{e.Len}")),
                // Content is recoverable from those blocks until reused; extraction is the carving tier (#12).
                ["recoverable"] = inode.Extents.Count > 0 ? "true" : "false",
                ["source"] = "ext4 jbd2 journal (pre-delete inode-table snapshot)",
            });

    // ---- pure parsers (no I/O — the tested core) ------------------------------------------------

    internal readonly record struct Ext4Geometry(
        int BlockSize, int InodeSize, uint InodesPerGroup, uint BlocksPerGroup, uint JournalInum,
        int DescSize, uint InodesCount, uint FirstDataBlock);

    /// <summary>Parse the ext4 superblock (the 1024 bytes at device offset 1024). Returns null if the
    /// magic is wrong or the extents feature is absent (we only support extent-mapped inodes in v1).</summary>
    internal static Ext4Geometry? ParseSuperblock(ReadOnlySpan<byte> sb)
    {
        if (!HasExt4Magic(sb))
            return null;
        uint incompat = BinaryPrimitives.ReadUInt32LittleEndian(sb[0x60..]);
        if ((incompat & IncompatExtents) == 0)
            return null; // legacy block-map only — deferred

        uint logBlockSize = BinaryPrimitives.ReadUInt32LittleEndian(sb[0x18..]);
        if (logBlockSize > 6) return null;   // ext4 block size is 1 KiB..64 KiB; larger shift = hostile/corrupt SB → reject (no huge/negative alloc)
        int blockSize = 1024 << (int)logBlockSize;
        int inodeSize = BinaryPrimitives.ReadUInt16LittleEndian(sb[0x58..]);
        if (inodeSize == 0) inodeSize = 128;
        if (inodeSize < 128 || inodeSize > blockSize) return null;   // guards inodesPerBlock divide-by-zero + ParseInode OOB slice
        bool is64 = (incompat & Incompat64Bit) != 0;
        int descSize = is64 ? Math.Max((int)BinaryPrimitives.ReadUInt16LittleEndian(sb[0xFE..]), 64) : 32;

        return new Ext4Geometry(
            BlockSize: blockSize,
            InodeSize: inodeSize,
            InodesPerGroup: BinaryPrimitives.ReadUInt32LittleEndian(sb[0x28..]),
            BlocksPerGroup: BinaryPrimitives.ReadUInt32LittleEndian(sb[0x20..]),
            JournalInum: BinaryPrimitives.ReadUInt32LittleEndian(sb[0xE0..]) is var ji && ji != 0 ? ji : 8u,
            DescSize: descSize,
            InodesCount: BinaryPrimitives.ReadUInt32LittleEndian(sb),
            FirstDataBlock: BinaryPrimitives.ReadUInt32LittleEndian(sb[0x14..]));
    }

    private static bool HasExt4Magic(ReadOnlySpan<byte> sb) =>
        sb.Length >= 0x100 && BinaryPrimitives.ReadUInt16LittleEndian(sb[0x38..]) == Ext4Magic;

    /// <summary>Distinguishes "not ext4 at all" from "ext4 but no extents feature" and names the
    /// fstype from mountinfo when known, so a non-ext4 volume reads as a capability limit, not "no deleted files".</summary>
    internal static string DescribeSuperblockFailure(byte[]? sb, string? fsType)
    {
        var fsNote = fsType is null
            ? "filesystem type could not be determined (raw device target, or no matching /proc/self/mountinfo entry)"
            : $"detected filesystem type is '{fsType}'";
        var reason = sb is not null && HasExt4Magic(sb)
            ? "an ext4 superblock is present, but the extents feature is absent (legacy block-map ext2/ext3 volume, unsupported in this build)"
            : "no ext4 superblock found (bad magic)";
        return $"ext4 recovery could not read the layout of this disk. {reason} — {fsNote}. The jbd2 journal recovery tier covers ext4 only; this is a " +
            "capability limit of this build, not a finding of \"no deleted files\" on this volume. Skipped.";
    }

    internal sealed class Ext4Inode
    {
        public ushort Mode { get; init; }
        public long Size { get; init; }
        public uint Atime { get; init; }
        public uint Ctime { get; init; }
        public uint Mtime { get; init; }
        public uint Dtime { get; init; }
        public ushort LinksCount { get; init; }
        public byte[] RawIBlock { get; init; } = Array.Empty<byte>();  // the 60-byte i_block area
        public IReadOnlyList<(uint Logical, long Physical, int Len)> Extents { get; init; } =
            Array.Empty<(uint, long, int)>();
        public bool IsDirectory => (Mode & 0xF000) == 0x4000;

        /// <summary>A genuinely deleted inode: ext4 sets i_dtime and zeroes i_links_count on unlink.
        /// The structural fields must ALSO be legal, because a journal block that is erased or 0xFF
        /// fill satisfies "dtime != 0" too — it yields S_IFMT 0xF000 (not a file type), links_count
        /// 65535 and a negative i_size, and reporting those as deleted files fabricates evidence.</summary>
        public bool IsDeleted =>
            Dtime != 0 && Dtime != uint.MaxValue
            && LinksCount == 0
            && IsPlausibleFileSize(Size)
            && IsValidFileType(Mode)
            && IsPlausibleDeletionTime(Dtime);
    }

    /// <summary>
    /// A deletion time that could actually have happened. The structural tests above already reject
    /// an all-0xFF slot, but a partially-overwritten one can still satisfy them while carrying a
    /// residual i_dtime of a few thousand seconds — measured on a real host, 23 of 389 reported
    /// deletions landed in 1970 and two in the future. A row claiming a file was deleted on
    /// 1970-01-01 03:17 is not evidence, and an examiner cannot act on it.
    ///
    /// The window is deliberately wide, not tuned to this machine: ext4 did not exist before 2001,
    /// and a clock set years ahead is itself worth reporting, so only the physically impossible is
    /// cut. The bound moves with the scan rather than being a hardcoded year.
    /// </summary>
    internal static bool IsPlausibleDeletionTime(uint dtime)
    {
        var when = DateTimeOffset.FromUnixTimeSeconds(dtime);
        return when >= new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero)
               && when <= DateTimeOffset.UtcNow.AddYears(1);
    }

    /// <summary>
    /// A file size ext4 could actually have held. The structural tests above reject an all-0xFF slot,
    /// but a partially-overwritten one can still satisfy them while carrying a residual i_size assembled
    /// from unrelated bytes — measured on a real host, two reported deletions claimed ~30 quadrillion
    /// bytes, three orders of magnitude past anything ext4 can address. A row claiming a 27-petabyte
    /// deleted file is not evidence, and an examiner cannot act on it.
    ///
    /// Like <see cref="IsPlausibleDeletionTime"/> the bound is deliberately wide, not tuned to this
    /// volume: ext4's absolute ceiling is 16 TiB (4 KiB blocks, the near-universal case), so only the
    /// physically impossible is cut rather than computing an exact per-geometry maximum.
    /// </summary>
    internal const long Ext4MaxFileSize = 16L * 1024 * 1024 * 1024 * 1024; // 16 TiB, ext4's documented max

    internal static bool IsPlausibleFileSize(long size) => size >= 0 && size <= Ext4MaxFileSize;

    /// <summary>S_IFMT must be one of the seven POSIX file types. 0xF000 (all-ones fill) and 0x0000
    /// (never-used slot) are not among them, which is exactly what separates an inode from fill.
    /// Internal: shared with <see cref="XfsDeletedCollector"/> — same POSIX mode bits, one check.</summary>
    internal static bool IsValidFileType(ushort mode) => (mode & 0xF000) switch
    {
        0x1000 or 0x2000 or 0x4000 or 0x6000 or 0x8000 or 0xA000 or 0xC000 => true,
        _ => false,
    };

    /// <summary>Parse one ext4 inode (<c>inodeSize</c> bytes). Extracts mode/size/MACB/links and the
    /// depth-0 inline extents. Never throws on a short/garbage slot — returns a record whose IsDeleted
    /// is false so the caller ignores it.</summary>
    internal static Ext4Inode? ParseInode(ReadOnlySpan<byte> b)
    {
        if (b.Length < 0x70) // we read i_size_high at 0x6C (min real inode is 128 bytes → always satisfied)
            return null;
        ushort mode = BinaryPrimitives.ReadUInt16LittleEndian(b);
        long sizeLo = BinaryPrimitives.ReadUInt32LittleEndian(b[0x04..]);
        long sizeHi = BinaryPrimitives.ReadUInt32LittleEndian(b[0x6C..]); // i_size_high for regular files
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(b[0x20..]);
        var iblock = b.Slice(0x28, 60).ToArray();

        var extents = (flags & ExtentsFlag) != 0 ? ParseInlineExtents(iblock) : Array.Empty<(uint, long, int)>();
        return new Ext4Inode
        {
            Mode = mode,
            Size = sizeLo | (sizeHi << 32),
            Atime = BinaryPrimitives.ReadUInt32LittleEndian(b[0x08..]),
            Ctime = BinaryPrimitives.ReadUInt32LittleEndian(b[0x0C..]),
            Mtime = BinaryPrimitives.ReadUInt32LittleEndian(b[0x10..]),
            Dtime = BinaryPrimitives.ReadUInt32LittleEndian(b[0x14..]),
            LinksCount = BinaryPrimitives.ReadUInt16LittleEndian(b[0x1A..]),
            RawIBlock = iblock,
            Extents = extents,
        };
    }

    /// <summary>Decode the depth-0 (inline, in-inode) ext4 extent tree from the 60-byte i_block area →
    /// (logical, physical, length) tuples. Depth &gt; 0 (index nodes pointing at extent blocks) is
    /// handled during device I/O by <see cref="ReadExtentPhysicalBlocks"/>, not here.</summary>
    internal static IReadOnlyList<(uint Logical, long Physical, int Len)> ParseInlineExtents(ReadOnlySpan<byte> iblock)
    {
        var result = new List<(uint, long, int)>();
        if (iblock.Length < 12 || BinaryPrimitives.ReadUInt16LittleEndian(iblock) != ExtentHeaderMagic)
            return result;
        int entries = BinaryPrimitives.ReadUInt16LittleEndian(iblock[0x02..]);
        int depth = BinaryPrimitives.ReadUInt16LittleEndian(iblock[0x06..]);
        if (depth != 0)
            return result; // index node → resolved during I/O, not in this pure inline decoder
        for (int i = 0; i < entries && 12 + (i + 1) * 12 <= iblock.Length; i++)
        {
            var e = iblock.Slice(12 + i * 12, 12);
            uint logical = BinaryPrimitives.ReadUInt32LittleEndian(e);
            int len = BinaryPrimitives.ReadUInt16LittleEndian(e[0x04..]);
            if (len > 32768) len -= 32768; // high bit = "uninitialized" — still a real block range
            long physical = ((long)BinaryPrimitives.ReadUInt16LittleEndian(e[0x06..]) << 32)
                            | BinaryPrimitives.ReadUInt32LittleEndian(e[0x08..]);
            result.Add((logical, physical, len));
        }
        return result;
    }

    /// <summary>Parse an ext4 linear directory block → (inode, name, file_type) entries. Used to
    /// re-link filenames to recovered inodes from journaled directory blocks. Validates rec_len /
    /// name_len so a non-directory block yields nothing rather than garbage.</summary>
    internal static IReadOnlyList<(long Inode, string Name, byte FileType)> ParseDirBlock(ReadOnlySpan<byte> block, int blockSize)
    {
        var result = new List<(long, string, byte)>();
        int pos = 0, limit = Math.Min(block.Length, blockSize);
        while (pos + 8 <= limit)
        {
            uint inode = BinaryPrimitives.ReadUInt32LittleEndian(block[pos..]);
            int recLen = BinaryPrimitives.ReadUInt16LittleEndian(block[(pos + 4)..]);
            int nameLen = block[pos + 6];
            byte fileType = block[pos + 7];
            if (recLen < 8 || pos + recLen > limit || (recLen & 3) != 0)
                break; // rec_len is always 4-aligned and covers the header — bail on a bad chain
            if (inode != 0 && nameLen > 0 && pos + 8 + nameLen <= limit
                && AcceptNameBytes(block.Slice(pos + 8, nameLen))) // "."/".." carry parent-chain evidence, not just filenames
                result.Add((inode, System.Text.Encoding.UTF8.GetString(block.Slice(pos + 8, nameLen)), fileType));
            pos += recLen;
        }
        return result;
    }

    /// <summary>Byte-scan a journaled ext4 directory block for structurally plausible dirents at EVERY
    /// offset, not just the live rec_len-chain's own stops — recovers a name ext4's unlink spliced out of
    /// the chain by extending the PREVIOUS entry's rec_len over it (not zeroing it), which the chain walk
    /// above steps straight past. Ports XfsDeletedCollector.ParseDataBlockEntries's byte-scan technique to
    /// ext4's little-endian, 4-byte-inode ext4_dir_entry_2 shape (vs. XFS's big-endian 8-byte-inode
    /// shape) — same idiom, different field widths. A candidate's own rec_len is NOT required to be
    /// structurally valid here (unlike ParseDirBlock's chain walk): at a byte-scan position it is stale
    /// bookkeeping from whatever entry used to occupy that span, not a real chain link, so it is read but
    /// ignored. "."/".." are accepted (not just plausible names) so a directory's own self-reference can
    /// still be found in slack, same as the chain-walk parser above.</summary>
    internal static IReadOnlyList<(long Inode, string Name, byte FileType)> ParseDirBlockSlack(ReadOnlySpan<byte> block, uint inodesCount)
    {
        var result = new List<(long, string, byte)>();
        for (int pos = 0; pos + 8 <= block.Length; pos++)
        {
            uint inode = BinaryPrimitives.ReadUInt32LittleEndian(block[pos..]);
            if (inode == 0 || inode > inodesCount)
                continue;
            int nameLen = block[pos + 6];
            byte fileType = block[pos + 7];
            if (nameLen < 1 || nameLen > 255 || pos + 8 + nameLen > block.Length)
                continue;
            var nameBytes = block.Slice(pos + 8, nameLen);
            if (AcceptNameBytes(nameBytes))
                result.Add((inode, System.Text.Encoding.UTF8.GetString(nameBytes), fileType));
        }
        return result;
    }

    /// <summary>"." / ".." or <see cref="IsPlausibleName"/>, decided on the raw bytes so the slack scan's
    /// thousands of rejected offsets per block allocate nothing. Exactly equivalent: UTF-8 bytes below 0x80
    /// decode to themselves and invalid sequences to U+FFFD, so a control char or '/' survives decoding
    /// iff its byte was there.</summary>
    internal static bool AcceptNameBytes(ReadOnlySpan<byte> name) =>
        name.Length > 0 && name.IndexOfAnyInRange((byte)0, (byte)0x1F) < 0 && name.IndexOf((byte)'/') < 0;

    // EXT4_FT_* dirent file-type nibble -> the S_IFMT bits (Mode & 0xF000) it corresponds to.
    private static readonly Dictionary<byte, ushort> Ext4FtToIfmt = new()
    {
        [1] = 0x8000, // regular file
        [2] = 0x4000, // directory
        [3] = 0x2000, // character device
        [4] = 0x6000, // block device
        [5] = 0x1000, // FIFO
        [6] = 0xC000, // socket
        [7] = 0xA000, // symlink
    };

    /// <summary>The inode-reuse corroboration rule (plan §3.1): a slack-carved name maps a name to an
    /// inode NUMBER at some unknown past moment, and ext4 reuses inode numbers — so a dirent whose
    /// file_type contradicts the RECOVERED inode's own S_IFMT is mechanical evidence of reuse and is
    /// rejected. file_type 0 (or any value outside the seven legal EXT4_FT_* types) neither confirms nor
    /// contradicts and passes through uncorroborated — the same posture <see cref="ComputePath"/> already
    /// takes for a live-tree inode-number match it can't independently verify either.</summary>
    internal static bool FileTypeCorroborates(byte fileType, ushort mode) =>
        fileType == 0 || (Ext4FtToIfmt.TryGetValue(fileType, out var ifmt) && ifmt == (mode & 0xF000));

    /// <summary>Strength order over sightings of the same inode number: a LIVE sighting outranks any
    /// SLACK one, and only within a kind does the newer transaction win. Live-beats-slack is not a
    /// preference, it is the difference between "this name was linked in this directory at seq N" and
    /// "these bytes sat in freed space in a block written by seq N, having been dead for an unknown
    /// while" — comparing the two by seq alone lets any high-churn directory (podman overlays, dpkg
    /// staging) launder a stale carve into the newest-looking evidence on the volume.</summary>
    private static bool Outranks(NameSighting a, NameSighting b) =>
        a.Live != b.Live ? a.Live : a.Seq > b.Seq;

    internal enum SlackResolution { None, Single, Ambiguous }

    internal readonly record struct SlackCandidateResult(
        SlackResolution Kind, string? Name, long? Parent, IReadOnlyList<string> Candidates, long RejectedByType);

    /// <summary>Resolve one inode's pool of candidate names (chain-walk + slack, pooled by
    /// <see cref="AddSlackCandidate"/>) to a single trustworthy name, or declare the collision unresolved
    /// rather than guess (plan §3.3). Pure and unit-tested — the production caller feeds it straight from
    /// <c>slackCandidates</c> plus the recovered inode's own Mode, nothing device-specific.</summary>
    internal static SlackCandidateResult ResolveSlackCandidates(
        IReadOnlyList<NameSighting> candidates, ushort mode, uint deleteSeq)
    {
        var corroborated = new List<NameSighting>();
        long rejected = 0;
        foreach (var c in candidates)
        {
            // Gate 1, both kinds: file_type vs S_IFMT — a symlink's old dirent cannot name a
            // directory-shaped inode. Weak alone (7 values, so two regular files always agree, which is
            // how a dpkg temp file once passed for a user .txt file), but purely mechanical.
            if (!FileTypeCorroborates(c.FileType, mode)) { rejected++; continue; }
            // Gate 2, LIVE sightings only: a name that was still CHAINED in its directory in a transaction
            // after the one recording this inode as deleted belongs to the number's next tenant, not to
            // this file. Sound for a live sighting, whose Seq is when the name demonstrably existed.
            // Deliberately NOT applied to slack, whose Seq is only an upper bound on the dead dirent's
            // age — rejecting slack on it would throw away exactly the post-delete carve of the correct
            // name that Phase 2 exists to recover.
            if (c.Live && c.Seq > deleteSeq) { rejected++; continue; }
            corroborated.Add(c);
        }
        if (corroborated.Count == 0)
            return new SlackCandidateResult(SlackResolution.None, null, null, Array.Empty<string>(), rejected);

        // Rank the survivors, then take the top tier. Ambiguity is a genuine TIE at the top — two names of
        // equal evidentiary weight — never merely "two names existed".
        var best = corroborated[0];
        foreach (var c in corroborated) if (Outranks(c, best)) best = c;
        var atBest = corroborated.Where(c => c.Live == best.Live && c.Seq == best.Seq).ToList();
        var distinctNames = atBest.Select(c => c.Name).Distinct().ToList();
        if (distinctNames.Count == 1)
            return new SlackCandidateResult(SlackResolution.Single, atBest[0].Name, atBest[0].Parent,
                distinctNames, rejected);
        return new SlackCandidateResult(SlackResolution.Ambiguous, null, null, distinctNames, rejected);
    }

    internal readonly record struct Jbd2Tag(long FsBlock, uint Flags);

    /// <summary>Parse a jbd2 descriptor block's tag list → the filesystem block each following journal
    /// data block is an old copy of. Handles v2 (8/12-byte) and v3/csum (16-byte) tags, 64-bit block
    /// numbers, and the per-tag UUID that follows unless SAME_UUID is set. jbd2 is big-endian on disk.</summary>
    internal static IReadOnlyList<Jbd2Tag> ParseDescriptorTags(ReadOnlySpan<byte> descBlock, int blockSize, bool is64, bool csumV3)
    {
        var tags = new List<Jbd2Tag>();
        int pos = 12; // after the 12-byte jbd2 header
        int limit = Math.Min(descBlock.Length, blockSize);
        while (pos + 8 <= limit)
        {
            long blockLo = BinaryPrimitives.ReadUInt32BigEndian(descBlock[pos..]);
            uint flags;
            long fsBlock;
            int tagSize;
            if (csumV3)
            {
                if (pos + 16 > limit) break;
                flags = BinaryPrimitives.ReadUInt32BigEndian(descBlock[(pos + 4)..]);
                long hi = is64 ? BinaryPrimitives.ReadUInt32BigEndian(descBlock[(pos + 8)..]) : 0;
                fsBlock = (hi << 32) | blockLo;
                tagSize = 16;
            }
            else
            {
                flags = BinaryPrimitives.ReadUInt16BigEndian(descBlock[(pos + 6)..]);
                long hi = 0;
                tagSize = 8;
                if (is64)
                {
                    if (pos + 12 > limit) break;
                    hi = BinaryPrimitives.ReadUInt32BigEndian(descBlock[(pos + 8)..]);
                    tagSize = 12;
                }
                fsBlock = (hi << 32) | blockLo;
            }
            tags.Add(new Jbd2Tag(fsBlock, flags));
            pos += tagSize;
            if ((flags & Jbd2FlagSameUuid) == 0)
                pos += 16; // 16-byte UUID follows this tag
            if ((flags & Jbd2FlagLastTag) != 0)
                break;
            if (tags.Count > 100_000)
                break; // guard against a corrupt descriptor
        }
        return tags;
    }

    // ---- device I/O helpers (Linux-only; not unit-tested here) -----------------------------------

    private static bool TryInodeTableGroup(long fsBlock, long[] inodeTables, int blocksPerGroupTable, Ext4Geometry g, out int group, out int blockInTable)
    {
        for (int i = 0; i < inodeTables.Length; i++)
        {
            if (inodeTables[i] > 0 && fsBlock >= inodeTables[i] && fsBlock < inodeTables[i] + blocksPerGroupTable)
            {
                group = i;
                blockInTable = (int)(fsBlock - inodeTables[i]);
                return true;
            }
        }
        group = -1; blockInTable = -1;
        return false;
    }

    private static long[] ReadInodeTableBlocks(Stream dev, Ext4Geometry g)
    {
        int groups = (int)((g.InodesCount + g.InodesPerGroup - 1) / g.InodesPerGroup);
        var tables = new long[groups];
        long gdtStart = (long)(g.FirstDataBlock + 1) * g.BlockSize;
        for (int i = 0; i < groups; i++)
        {
            var d = ReadAt(dev, gdtStart + (long)i * g.DescSize, g.DescSize);
            if (d is null || d.Length < 12) { tables[i] = 0; continue; }
            long lo = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(0x08));
            long hi = g.DescSize >= 64 ? BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(0x28)) : 0;
            tables[i] = (hi << 32) | lo;
        }
        return tables;
    }

    private static byte[]? ReadInode(Stream dev, Ext4Geometry g, long[] inodeTables, long ino)
    {
        if (ino < 1) return null;
        int group = (int)((ino - 1) / g.InodesPerGroup);
        if (group >= inodeTables.Length || inodeTables[group] == 0) return null;
        long index = (ino - 1) % g.InodesPerGroup;
        long offset = inodeTables[group] * g.BlockSize + index * g.InodeSize;
        return ReadAt(dev, offset, g.InodeSize);
    }

    /// <summary>Resolve an inode's extent tree to its physical data blocks, reading one level of index
    /// nodes from the device when depth &gt; 0 (a large journal is usually depth 1). Returns blocks in
    /// logical order. Depth &gt; 1 is bounded-and-dropped (disclosed ceiling).</summary>
    private static List<long> ReadExtentPhysicalBlocks(Stream dev, Ext4Geometry g, byte[] iblock, int maxBlocks)
    {
        var blocks = new List<long>();
        CollectExtents(dev, g, iblock, blocks, maxBlocks, depthGuard: 3);
        return blocks;
    }

    private static void CollectExtents(Stream dev, Ext4Geometry g, ReadOnlySpan<byte> node, List<long> blocks, int maxBlocks, int depthGuard)
    {
        if (depthGuard <= 0 || node.Length < 12 || BinaryPrimitives.ReadUInt16LittleEndian(node) != ExtentHeaderMagic)
            return;
        int entries = BinaryPrimitives.ReadUInt16LittleEndian(node[0x02..]);
        int depth = BinaryPrimitives.ReadUInt16LittleEndian(node[0x06..]);
        for (int i = 0; i < entries && blocks.Count < maxBlocks; i++)
        {
            int off = 12 + i * 12;
            if (off + 12 > node.Length) break;
            var e = node.Slice(off, 12);
            if (depth == 0)
            {
                int len = BinaryPrimitives.ReadUInt16LittleEndian(e[0x04..]);
                if (len > 32768) len -= 32768;
                long phys = ((long)BinaryPrimitives.ReadUInt16LittleEndian(e[0x06..]) << 32)
                            | BinaryPrimitives.ReadUInt32LittleEndian(e[0x08..]);
                for (int k = 0; k < len && blocks.Count < maxBlocks; k++)
                    blocks.Add(phys + k);
            }
            else
            {
                long child = ((long)BinaryPrimitives.ReadUInt16LittleEndian(e[0x08..]) << 32)
                             | BinaryPrimitives.ReadUInt32LittleEndian(e[0x04..]);
                var childBlk = ReadBlock(dev, g, child);
                if (childBlk is not null)
                    CollectExtents(dev, g, childBlk, blocks, maxBlocks, depthGuard - 1);
            }
        }
    }

    /// <summary>Serves journal blocks from 1 MiB windows, each read as its physically contiguous runs —
    /// one device read per run instead of a seek + 4 KiB read per block (~120k syscalls on a 512 MB
    /// journal). Returns a copy per block, so callers keep the per-block byte[] they had.</summary>
    private sealed class JournalWindow(Stream dev, Ext4Geometry g, List<long> blocks)
    {
        private const int Span = 256;
        private readonly byte[]?[] _runs = new byte[Span][];
        private readonly int[] _offsetInRun = new int[Span];
        private int _start = -1, _count;

        public byte[]? Get(int j)
        {
            if (j < _start || j >= _start + _count)
                Load(j);
            var run = _runs[j - _start];
            int off = _offsetInRun[j - _start] * g.BlockSize;
            if (run is null || off >= run.Length)
                return null;
            return run.AsSpan(off, Math.Min(g.BlockSize, run.Length - off)).ToArray();
        }

        private void Load(int j)
        {
            _start = j;
            _count = Math.Min(Span, blocks.Count - j);
            for (int k = 0; k < _count;)
            {
                int len = 1;
                while (k + len < _count && blocks[j + k + len] == blocks[j + k] + len)
                    len++;
                var run = blocks[j + k] <= 0 ? null : ReadAt(dev, blocks[j + k] * g.BlockSize, len * g.BlockSize);
                for (int m = 0; m < len; m++)
                    (_runs[k + m], _offsetInRun[k + m]) = (run, m);
                k += len;
            }
        }
    }

    private static byte[]? ReadBlock(Stream dev, Ext4Geometry g, long blockNo) =>
        blockNo <= 0 ? null : ReadAt(dev, blockNo * g.BlockSize, g.BlockSize);

    /// <summary>Bounded, exception-safe raw read. Internal: shared with <see cref="XfsDeletedCollector"/>.</summary>
    internal static byte[]? ReadAt(Stream s, long offset, int count)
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

    /// <summary>Resolve a --target (a block device, or a path on a mounted volume) to the block
    /// device node by longest-mountpoint match in /proc/self/mountinfo. Returns null if unresolvable.
    /// Also reports the mounted fstype (null for a raw /dev/... target with no mountinfo row).
    /// Internal: shared with <see cref="XfsDeletedCollector"/> — do not duplicate.</summary>
    internal static string? ResolveBlockDevice(string target, out string? fsType)
    {
        fsType = null;
        if (target.StartsWith("/dev/", StringComparison.Ordinal))
            return target;
        string real;
        try { real = Path.GetFullPath(target); }
        catch { return null; }

        string? best = null; int bestLen = -1; string? bestFsType = null;
        foreach (var (mountPoint, fst, dev, _) in ParseMountinfo())
        {
            if ((real == mountPoint || real.StartsWith(mountPoint.TrimEnd('/') + "/", StringComparison.Ordinal))
                && mountPoint.Length > bestLen && dev.StartsWith("/dev/", StringComparison.Ordinal))
            {
                best = dev; bestLen = mountPoint.Length; bestFsType = fst;
            }
        }
        fsType = bestFsType;
        return best;
    }

    /// <summary>The mount row holding <paramref name="path"/> (longest mountpoint, last row wins a tie), whatever its
    /// source: tmpfs and network mounts are returned too, unlike <see cref="ResolveBlockDevice"/>. Null if unresolvable.</summary>
    internal static (string Source, string FsType, string MajMin)? ResolveMount(string path, IEnumerable<string>? mountinfoLines = null)
    {
        string real;
        try { real = Path.GetFullPath(path); }
        catch { return null; }
        (string, string, string)? best = null; int bestLen = -1;
        foreach (var (mountPoint, fst, dev, majMin) in mountinfoLines is null ? ParseMountinfo() : ParseMountinfoLines(mountinfoLines))
            if ((real == mountPoint || real.StartsWith(mountPoint.TrimEnd('/') + "/", StringComparison.Ordinal)) && mountPoint.Length >= bestLen)
            { best = (dev, fst, majMin); bestLen = mountPoint.Length; }
        return best;
    }

    /// <summary>Parse /proc/self/mountinfo rows as (mountpoint, fstype, device, major:minor). Shared by
    /// <see cref="ResolveBlockDevice"/> and the live-tree path-completion mount-boundary check.</summary>
    private static List<(string MountPoint, string FsType, string Device, string MajMin)> ParseMountinfo()
    {
        string[] lines;
        try { lines = File.ReadAllLines("/proc/self/mountinfo"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return new(); }
        return ParseMountinfoLines(lines);
    }

    internal static List<(string MountPoint, string FsType, string Device, string MajMin)> ParseMountinfoLines(IEnumerable<string> lines)
    {
        var rows = new List<(string, string, string, string)>();
        foreach (var line in lines)
        {
            // mountinfo: "... <mountpoint> ... - <fstype> <device> ..."; split on the " - " separator.
            var sep = line.IndexOf(" - ", StringComparison.Ordinal);
            if (sep < 0) continue;
            var pre = line[..sep].Split(' ');
            var post = line[(sep + 3)..].Split(' ');
            if (pre.Length < 5 || post.Length < 2) continue;
            rows.Add((UnescapeMountinfo(pre[4]), post[0], UnescapeMountinfo(post[1]), pre[2]));
        }
        return rows;
    }

    /// <summary>mountinfo writes space, tab, newline and backslash as \040 \011 \012 \134 (octal bytes); decode them so paths compare.</summary>
    internal static string UnescapeMountinfo(string field)
    {
        if (field.IndexOf('\\') < 0) return field;
        var sb = new System.Text.StringBuilder(field.Length);
        var pending = new List<byte>();
        void Flush() { if (pending.Count > 0) { sb.Append(System.Text.Encoding.UTF8.GetString(pending.ToArray())); pending.Clear(); } }
        for (var i = 0; i < field.Length; i++)
        {
            if (field[i] == '\\' && IsOctal(field, i + 1)) { pending.Add((byte)Convert.ToInt32(field.Substring(i + 1, 3), 8)); i += 3; }
            else { Flush(); sb.Append(field[i]); }
        }
        Flush();
        return sb.ToString();
    }

    private static bool IsOctal(string s, int at) => at + 3 <= s.Length && s.AsSpan(at, 3).IndexOfAnyExceptInRange('0', '7') < 0;

    /// <summary>Internal: shared with <see cref="XfsDeletedCollector"/>'s XDB3/XDD3 name recovery.</summary>
    internal static bool IsPlausibleName(string name)
    {
        if (name.Length == 0 || name is "." or "..") return false;
        foreach (var c in name)
            if (c < 0x20 || c == '/') return false;
        return true;
    }

    internal static string? UnixIso(uint seconds) =>
        seconds == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime.ToString("O");

    // ---- L-DPKG-STAGING: dpkg atomic-write staging + control-file name/transaction corroboration ----

    private static readonly Regex DpkgStagingNameRe = new(@"\.dpkg-(tmp|new|old|dist)$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex DpkgControlNameRe = new(
        @"\.(md5sums|list|preinst|postinst|prerm|postrm|triggers|shlibs|symbols|conffiles|templates|config)$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private const int DpkgTransactionWindowSeconds = 120;

    /// <summary>dpkg's own atomic-write naming (dpkg(1)) or dpkg-deb(1) control-member name — describes
    /// what the OBJECT is, not who wrote it (CLAUDE.md §1a). Pure, unit-tested.</summary>
    internal static bool IsDpkgStagingOrControlName(string? name) =>
        !string.IsNullOrEmpty(name) && (DpkgStagingNameRe.IsMatch(name) || DpkgControlNameRe.IsMatch(name));

    /// <summary>True when any dpkg.log transaction timestamp (already converted to UTC by the caller)
    /// falls within ±120s of a deletion's dtime. Pure, unit-tested.</summary>
    internal static bool HasNearbyDpkgTransaction(IReadOnlyList<DateTimeOffset> dpkgTimestampsUtc, uint dtimeUnixSeconds)
    {
        if (dtimeUnixSeconds == 0 || dpkgTimestampsUtc.Count == 0)
            return false;
        var dtime = DateTimeOffset.FromUnixTimeSeconds(dtimeUnixSeconds);
        foreach (var t in dpkgTimestampsUtc)
            if (Math.Abs((t - dtime).TotalSeconds) <= DpkgTransactionWindowSeconds)
                return true;
        return false;
    }

    /// <summary>Reads every timestamp out of /var/log/dpkg.log(.1), converting from the TARGET's own
    /// local timezone (resolved via /etc/localtime) to UTC — dpkg.log is written in LOCAL time, and
    /// converting with the EXAMINER's own zone instead is exactly the trap this rule exists to avoid.
    /// <paramref name="timezoneResolved"/> is false, and the returned list is empty, when the target's
    /// zone cannot be determined — the caller must then exclude nothing rather than guess at an offset.</summary>
    private static List<DateTimeOffset> LoadDpkgLogTimestampsUtc(out bool timezoneResolved)
    {
        timezoneResolved = false;
        var times = new List<DateTimeOffset>();
        var tz = ResolveTargetTimeZone();
        if (tz is null)
            return times;
        timezoneResolved = true;

        foreach (var path in new[] { "/var/log/dpkg.log", "/var/log/dpkg.log.1" })
        {
            if (!File.Exists(path))
                continue;
            try
            {
                foreach (var line in File.ReadLines(path))
                {
                    if (line.Length < 19)
                        continue;
                    if (!DateTime.TryParseExact(line[..19], "yyyy-MM-dd HH:mm:ss",
                            System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var local))
                        continue;
                    var offset = tz.GetUtcOffset(local);
                    times.Add(new DateTimeOffset(local, offset).ToUniversalTime());
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* this file's contribution is simply unavailable */ }
        }
        return times;
    }

    /// <summary>Resolves the TARGET's own timezone from the /etc/localtime symlink (points at
    /// /usr/share/zoneinfo/&lt;Region&gt;/&lt;City&gt; on every mainstream distro) — never the examiner's
    /// scanning-host zone. Null when /etc/localtime is not a symlink, or names a zone this runtime does
    /// not recognise (e.g. a TZif copy rather than a symlink — a rarer layout, disclosed as unresolved
    /// rather than guessed at).</summary>
    private static TimeZoneInfo? ResolveTargetTimeZone()
    {
        const string localtimePath = "/etc/localtime";
        try
        {
            var target = File.ResolveLinkTarget(localtimePath, returnFinalTarget: true)?.FullName;
            if (target is null)
                return null;
            var marker = "zoneinfo/";
            var idx = target.Replace('\\', '/').IndexOf(marker, StringComparison.Ordinal);
            if (idx < 0)
                return null;
            var id = target[(idx + marker.Length)..];
            return TimeZoneInfo.FindSystemTimeZoneById(id);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TimeZoneNotFoundException or InvalidTimeZoneException or ArgumentException)
        {
            return null;
        }
    }

    // ---- L-DEL-BURST: a chain of >=20 name_only deletions with gaps <=5s is one act -----------------

    private const int DeletionBurstMinCount = 20;
    private const double DeletionBurstMaxGapSeconds = 5;

    /// <summary>
    /// L-DEL-BURST: §2c -- a bulk-deletion act (e.g. <c>rm -rf</c>) writes many name_only rows in
    /// rapid succession; reporting one row per name buries the act among its own volume. Chains
    /// name_only rows (sorted by deleted_time_utc) whenever the gap to the next one is &lt;=5s; a chain
    /// reaching &gt;=20 members collapses into ONE summary row carrying every name, the dir/file/symlink
    /// split, and the burst's own time span. Removes nothing: a shorter run stays as individual rows.
    /// Pure and unit-tested.
    /// </summary>
    internal static List<Fact> AggregateDeletionBursts(List<Fact> facts, string moduleId, out int absorbedCount, out int burstRowCount)
    {
        absorbedCount = 0;
        burstRowCount = 0;
        var withTime = facts
            .Select(f => (Fact: f, Time: TryParseIso(f.Fields.GetValueOrDefault("deleted_time_utc"))))
            .Where(x => x.Fact.Fields.GetValueOrDefault("path_confidence") == "name_only" && x.Time is not null)
            .OrderBy(x => x.Time)
            .ToList();
        if (withTime.Count == 0)
            return facts;

        var bursts = new List<List<Fact>>();
        List<Fact>? current = null;
        DateTimeOffset? last = null;
        foreach (var (fact, time) in withTime)
        {
            if (current is not null && last is not null && (time!.Value - last.Value).TotalSeconds <= DeletionBurstMaxGapSeconds)
                current.Add(fact);
            else
            {
                current = new List<Fact> { fact };
                bursts.Add(current);
            }
            last = time;
        }

        var qualifying = bursts.Where(b => b.Count >= DeletionBurstMinCount).ToList();
        if (qualifying.Count == 0)
            return facts;

        var burstMembers = new HashSet<Fact>(qualifying.SelectMany(b => b), ReferenceEqualityComparer.Instance);
        var others = facts.Where(f => !burstMembers.Contains(f)).ToList();
        foreach (var burst in qualifying)
        {
            var dirs = burst.Count(f => f.Fields.GetValueOrDefault("is_directory") == "true");
            var symlinks = burst.Count(f => IsSymlinkMode(f.Fields.GetValueOrDefault("mode_octal")));
            var files = burst.Count - dirs - symlinks;
            var times = burst.Select(f => TryParseIso(f.Fields.GetValueOrDefault("deleted_time_utc"))).Where(t => t is not null).Select(t => t!.Value).ToList();

            others.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["summary_type"] = "deletion_burst",
                ["count"] = burst.Count.ToString(),
                ["first_deleted_utc"] = times.Count > 0 ? times.Min().ToString("O") : null,
                ["last_deleted_utc"] = times.Count > 0 ? times.Max().ToString("O") : null,
                ["directories_deleted"] = dirs.ToString(),
                ["files_deleted"] = files.ToString(),
                ["symlinks_deleted"] = symlinks.ToString(),
                ["names"] = string.Join("; ", burst.Select(f => f.Fields.GetValueOrDefault("file_name")).Where(n => !string.IsNullOrEmpty(n))),
                ["note"] = $"a chain of {burst.Count:N0} name_only deletions with gaps <=5s between them -- one " +
                    "bulk-deletion act (e.g. 'rm -rf'), not one row per name. Every recovered name is in 'names'.",
                ["source"] = "ext4 jbd2 journal (pre-delete inode-table snapshot)",
            }));
            burstRowCount++;
        }
        absorbedCount = burstMembers.Count;
        return others;
    }

    private static bool IsSymlinkMode(string? modeOctal)
    {
        if (string.IsNullOrEmpty(modeOctal))
            return false;
        try { return (Convert.ToInt32(modeOctal, 8) & 0xF000) == 0xA000; }
        catch (Exception ex) when (ex is FormatException or OverflowException) { return false; }
    }

    private static DateTimeOffset? TryParseIso(string? iso) =>
        DateTimeOffset.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind, out var dto) ? dto : null;
}
