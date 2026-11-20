using ForenSight.Modules.Crossplatform;

namespace ForenSight.Modules.Common;

// NTFS $Bitmap reader (docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4, NTFS section). Reuses the boot-sector and
// FILE-record parsers already built (and real-host verified) for deleted-file recovery — NtfsBootSector,
// MftDeletedCollector.ParseRecord/DecodeDataRuns — rather than a second NTFS reader. $Bitmap is MFT record
// 6, reached through record 0's OWN $DATA run list ($MFT is frequently fragmented; assuming it is contiguous
// from the boot sector's $MFT LCN reads the wrong records on most real disks).
internal static partial class AllocationMap
{
    private const int NtfsStreamChunkBytes = 1 << 20; // stream $Bitmap in ~1 MiB reads, never materialise it whole

    /// <summary>Probes the already-read boot sector for the NTFS OEM ID. Null (dispatch moves on) when it
    /// isn't NTFS at all; otherwise always a definite <see cref="FreeSpace"/> — recognised or a named refusal
    /// — because the magic having matched means this reader owns the outcome.</summary>
    private static FreeSpace? TryNtfs(Stream s, long volumeOffset, long volumeLength, byte[] boot)
    {
        if (!boot.AsSpan(0x03, 8).SequenceEqual("NTFS    "u8))
            return null;

        var geo = NtfsBootSector.TryParse(boot);
        if (geo is null)
            return FreeSpace.Unrecognised(
                "NTFS: the boot sector carries an out-of-range geometry (bytes-per-sector, sectors-per-cluster, $MFT LCN or record size)");

        return Ntfs(s, volumeOffset, volumeLength, geo);
    }

    private static FreeSpace Ntfs(Stream s, long volumeOffset, long volumeLength, NtfsBootSector geo)
    {
        long bytesPerCluster = geo.BytesPerCluster;
        int recordSize = geo.RecordSize;

        // The boot sector's OWN declared volume size is image-controlled too — cross-check it against the
        // surface actually available, the same way ext4's blocksCount (E1) and APFS's container block count
        // (A13) are. TotalSectors == 0 means "unreadable/absent" (every pre-existing synthetic fixture) and
        // takes the untouched, pre-existing path below. `checked` catches a hostile TotalSectors large enough
        // to overflow the multiply rather than silently wrapping into a small, wrong byte count.
        long declaredBytes;
        try { declaredBytes = checked(geo.TotalSectors * geo.BytesPerSector); }
        catch (OverflowException) { declaredBytes = long.MaxValue; }

        if (geo.TotalSectors > 0 && declaredBytes > volumeLength)
            return FreeSpace.Unrecognised(
                $"NTFS: the boot sector declares a volume of {declaredBytes:N0} bytes but the surface holds " +
                $"only {volumeLength:N0} — a truncated image; the map is refused rather than guessed");

        // A volume declared SMALLER than the surface (a logical volume sitting inside a bigger container/
        // image) means $Bitmap covers only the DECLARED clusters — trailing bytes past that boundary are
        // not part of this volume and must not be reported as free just because the surface happens to
        // extend past it. clusterCount below is sized from this, not from the raw stream length.
        long effectiveVolumeLength = geo.TotalSectors > 0 ? declaredBytes : volumeLength;

        long mftStart = volumeOffset + geo.MftLcn * bytesPerCluster; // bounds already checked by NtfsBootSector.TryParse

        var rec0Buf = ReadExact(s, mftStart, recordSize);
        var rec0 = rec0Buf is null ? null : MftDeletedCollector.ParseRecord(rec0Buf, 0);
        if (rec0 is null || rec0.DataRuns.Count == 0)
            return FreeSpace.Unrecognised("NTFS: $MFT record 0 could not be read or fails its FILE/fixup check");

        // Record 6 ($Bitmap) is located by walking record 0's OWN run list, not assumed contiguous from
        // the boot sector's $MFT LCN — the MFT itself is frequently fragmented on a real, aged volume.
        var rec6Buf = ReadFileRecordFromRuns(s, volumeOffset, rec0.DataRuns, bytesPerCluster, recordSize, recordIndex: 6);
        var rec6 = rec6Buf is null ? null : MftDeletedCollector.ParseRecord(rec6Buf, 6);
        if (rec6 is null)
            return FreeSpace.Unrecognised("NTFS: $MFT record 6 could not be read or fails its FILE/fixup check");

        if (rec6.HasAttributeList || rec6.ResidentData || rec6.DataRuns.Count == 0)
            return FreeSpace.Unrecognised(
                "NTFS: $Bitmap (record 6) has no non-resident unnamed $DATA, or carries an $ATTRIBUTE_LIST this reader does not follow");

        long clusterCount = effectiveVolumeLength / bytesPerCluster;
        if (clusterCount <= 0)
            return FreeSpace.Unrecognised("NTFS: the volume reports no free clusters at all");
        long neededBitmapBytes = (clusterCount + 7) / 8;

        // Nothing above proves record 6 IS $Bitmap — only that it FILE/fixup-parses and has a plausible
        // $DATA shape. A $MFT run list that is mis-mapped (or maliciously crafted) could land record index 6
        // on an unrelated file that happens to parse cleanly, producing a plausible but WRONG map that still
        // reports Recognised. Cross-check against the identity fields MftRecord already exposes before
        // trusting a single byte of its content as the allocation bitmap.
        if (!rec6.InUse || rec6.FileName != "$Bitmap" || (rec6.RealSize ?? 0) < neededBitmapBytes)
            return FreeSpace.Unrecognised(
                $"NTFS: $MFT record 6 does not identify itself as $Bitmap (in-use={rec6.InUse}, " +
                $"name='{rec6.FileName ?? "(none)"}', size={(rec6.RealSize is long rs ? rs.ToString("N0") : "unknown")} " +
                $"bytes but {neededBitmapBytes:N0} are needed for {clusterCount:N0} clusters) — refusing rather " +
                "than trust an unrelated or mis-mapped file's data as the allocation bitmap");

        var builder = new FreeRunBuilder();
        long clusterCursor = 0, bytesCovered = 0;

        foreach (var (lenClusters, startLcn) in rec6.DataRuns)
        {
            if (clusterCursor >= clusterCount) break;
            if (lenClusters <= 0) continue;
            if (startLcn < 0) // a sparse hole in $Bitmap covers no real bits — cannot be trusted as "all free"
                return FreeSpace.Unrecognised(
                    $"NTFS: $Bitmap's run list is sparse, reaches past the volume, or covers {bytesCovered:N0} bytes where {neededBitmapBytes:N0} are needed for {clusterCount:N0} clusters");

            long runByteStart = volumeOffset + startLcn * bytesPerCluster;
            long runByteLen = lenClusters * bytesPerCluster;
            if (startLcn < 0 || runByteLen <= 0 || runByteStart < volumeOffset || runByteStart + runByteLen > volumeOffset + volumeLength)
                return FreeSpace.Unrecognised(
                    $"NTFS: $Bitmap's run list is sparse, reaches past the volume, or covers {bytesCovered:N0} bytes where {neededBitmapBytes:N0} are needed for {clusterCount:N0} clusters");

            for (long off = 0; off < runByteLen && clusterCursor < clusterCount; off += NtfsStreamChunkBytes)
            {
                int chunkLen = (int)Math.Min(NtfsStreamChunkBytes, runByteLen - off);
                var chunk = ReadExact(s, runByteStart + off, chunkLen);
                if (chunk is null)
                    return FreeSpace.Unrecognised(
                        $"NTFS: $Bitmap's run list is sparse, reaches past the volume, or covers {bytesCovered:N0} bytes where {neededBitmapBytes:N0} are needed for {clusterCount:N0} clusters");

                long unitsThisChunk = Math.Min((long)chunk.Length * 8, clusterCount - clusterCursor);
                long baseCluster = clusterCursor;
                BitRuns(chunk, baseCluster, unitsThisChunk, (u, n) => builder.Add(volumeOffset + u * bytesPerCluster, n * bytesPerCluster));
                clusterCursor += unitsThisChunk;
                bytesCovered += chunk.Length;
            }
        }

        if (clusterCursor < clusterCount)
            return FreeSpace.Unrecognised(
                $"NTFS: $Bitmap's run list is sparse, reaches past the volume, or covers {bytesCovered:N0} bytes where {neededBitmapBytes:N0} are needed for {clusterCount:N0} clusters");

        // N2: volume slack. A volume declared SMALLER than the surface (TotalSectors < the container's own
        // length — a logical volume sitting inside a bigger image, or one deliberately shrunk) leaves the
        // tail [fsEnd, volumeEnd) past $Bitmap's own coverage unaccounted for anywhere else: CarvingModule
        // would silently never scan it while this map still reports Recognised. Add it as free — over-
        // inclusion, never omission, mirroring ext4's identical N2 fix — appended in ascending order (the
        // order FreeRunBuilder.Add expects; fsEnd is past every cluster-derived extent above).
        //
        // NTFS keeps a backup copy of the boot sector in the LAST sector of the DECLARED volume, i.e. at
        // byte offset volumeOffset + declaredBytes (TotalSectors*BytesPerSector) — NOT at fsEnd. The two
        // coincide only when declaredBytes happens to be cluster-aligned; on a REAL volume it usually is
        // NOT, because the volume's own last physical sector is reserved for this backup and TotalSectors
        // is one sector short of the surface it sits on (BLOCKING security finding, measured: a 64 MiB
        // mkntfs image, 4K clusters, TotalSectors=131,071 -> declaredBytes=67,108,352, fsEnd=67,104,768 —
        // a 3,584-byte gap BEFORE the backup sector, not starting at it). That sector is fixed, always-
        // present filesystem metadata, never actually free space, so it — and ONLY it — is excluded from
        // the two slack regions this straddles: [fsEnd, backup) below the backup, and whatever surface
        // remains past it, [backup + BytesPerSector, volumeEnd).
        long fsEnd = volumeOffset + clusterCount * bytesPerCluster;
        long volumeEnd = volumeOffset + volumeLength;
        long addedSlackBytes = 0;
        if (geo.TotalSectors > 0)
        {
            long backupBootSector = volumeOffset + declaredBytes;
            long beforeBackupEnd = Math.Min(backupBootSector, volumeEnd);
            if (fsEnd < beforeBackupEnd)
            {
                long len = beforeBackupEnd - fsEnd;
                builder.Add(fsEnd, len);
                addedSlackBytes += len;
            }

            long afterBackupStart = backupBootSector + geo.BytesPerSector;
            if (afterBackupStart < volumeEnd)
            {
                long len = volumeEnd - afterBackupStart;
                builder.Add(afterBackupStart, len);
                addedSlackBytes += len;
            }
        }

        var extents = builder.Finish();
        if (builder.Overflowed)
            return FreeSpace.Unrecognised($"NTFS: over {MaxExtents:N0} free extents — too fragmented to map");
        if (extents.Count == 0)
            return FreeSpace.Unrecognised("NTFS: the volume reports no free clusters at all");

        // A final sanity check on the derived map itself, independent of the identity check above: cluster 0
        // (the boot sector) and the cluster $MFT itself starts at are fixed, always-allocated metadata on any
        // real NTFS volume. If the map says either is FREE, something upstream is wrong (wrong $Bitmap, wrong
        // cluster numbering) and the map cannot be trusted, however plausible it otherwise looks.
        if (ClusterIsFree(extents, volumeOffset))
            return FreeSpace.Unrecognised(
                "NTFS: the derived free map marks cluster 0 (the boot sector) as free, which contradicts the " +
                "volume's own fixed metadata — the bitmap cannot be trusted");
        if (ClusterIsFree(extents, volumeOffset + geo.MftLcn * bytesPerCluster))
            return FreeSpace.Unrecognised(
                "NTFS: the derived free map marks the $MFT's own start cluster as free, which contradicts the " +
                "volume's own fixed metadata — the bitmap cannot be trusted");

        var label = $"NTFS ({clusterCount:N0} clusters of {bytesPerCluster:N0} bytes; $Bitmap read from the raw " +
            "volume — on a mounted volume it can lag clusters freed moments before, which are then not scanned)" +
            (addedSlackBytes > 0
                ? $" + {addedSlackBytes:N0} byte{(addedSlackBytes == 1 ? "" : "s")} of volume slack past the filesystem's own declared end, " +
                  "excluding the backup boot sector (the volume is smaller than its surface — over-inclusion, never omission)"
                : "");
        return new FreeSpace(true, label, extents, bytesPerCluster);
    }

    /// <summary>True when every byte of [start, start+length) lies inside ONE free extent; extents are merged, so a range spanning two is never wholly free.</summary>
    internal static bool RangeIsFree(IReadOnlyList<(long Offset, long Length)> extents, long start, long length)
    {
        int lo = 0, hi = extents.Count - 1;
        while (lo <= hi)
        {
            int mid = lo + (hi - lo) / 2;
            var (offset, len) = extents[mid];
            if (start < offset) hi = mid - 1;
            else if (start >= offset + len) lo = mid + 1;
            else return start + length <= offset + len;
        }
        return false;
    }

    /// <summary>True if <paramref name="byteOffset"/> falls inside one of the (sorted, non-overlapping)
    /// free extents <see cref="FreeRunBuilder.Finish"/> produces. Binary search: an NTFS map can legitimately
    /// hold up to <c>MaxExtents</c> entries and this is called from a hot-enough path (once per sanity check,
    /// but on the full extent list) to be worth more than a linear scan.</summary>
    private static bool ClusterIsFree(IReadOnlyList<(long Offset, long Length)> extents, long byteOffset)
    {
        int lo = 0, hi = extents.Count - 1;
        while (lo <= hi)
        {
            int mid = lo + (hi - lo) / 2;
            var (offset, length) = extents[mid];
            if (byteOffset < offset) hi = mid - 1;
            else if (byteOffset >= offset + length) lo = mid + 1;
            else return true;
        }
        return false;
    }

    /// <summary>Map a FILE-record INDEX (e.g. 6) to its bytes by walking a run list describing the logical
    /// byte layout of the file that owns it ($MFT, via record 0's own $DATA runs) — never assumes the
    /// record sits in the first/only run. Returns null if the index falls in a sparse hole, past the end
    /// of the run list, or the record's bytes are not wholly contained in one physical run (a v1 limit:
    /// a record straddling a fragment boundary is vanishingly rare in practice and is reported as an
    /// unreadable record rather than risk assembling it from two unrelated physical extents).</summary>
    private static byte[]? ReadFileRecordFromRuns(Stream s, long volumeOffset,
        IReadOnlyList<(long LengthClusters, long StartLcn)> runs, long bytesPerCluster, int recordSize, long recordIndex)
    {
        long logicalByteStart = recordIndex * (long)recordSize;
        long logicalClusterStart = logicalByteStart / bytesPerCluster;
        long offsetWithinCluster = logicalByteStart % bytesPerCluster;

        long clusterCursor = 0;
        foreach (var (lenClusters, startLcn) in runs)
        {
            if (lenClusters <= 0) continue;
            if (logicalClusterStart < clusterCursor + lenClusters)
            {
                if (startLcn < 0) return null; // the record would live in a sparse hole
                long clusterWithinRun = logicalClusterStart - clusterCursor;
                long physicalStart = volumeOffset + (startLcn + clusterWithinRun) * bytesPerCluster + offsetWithinCluster;
                long runEnd = volumeOffset + (startLcn + lenClusters) * bytesPerCluster;
                if (physicalStart + recordSize > runEnd)
                    return null; // record straddles a fragment boundary — v1 does not assemble across runs
                return ReadExact(s, physicalStart, recordSize);
            }
            clusterCursor += lenClusters;
        }
        return null; // the run list does not cover this record index at all
    }
}
