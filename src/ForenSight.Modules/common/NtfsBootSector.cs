using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

/// <summary>
/// NTFS <c>$Boot</c> (sector 0) geometry — the four numbers every raw-volume consumer needs before it
/// can locate a single byte of the filesystem: cluster size, the <c>$MFT</c> start LCN, and the FILE
/// record size. Extracted from <see cref="ForenSight.Modules.Crossplatform.MftDeletedCollector"/> so
/// that collector and <see cref="ForenSight.Modules.Windows.WindowsRawVolumeReader"/> share ONE
/// parse (Gateway #15 §6.2 — the raw-volume reader is the suite's foundation).
///
/// Pure function over a 512-byte buffer, no I/O — the tested core. Every field is attacker-controlled
/// (a seized volume's boot sector is untrusted input), so every value is range-checked before it is
/// returned; a rejected boot sector yields <c>null</c>, never a throw and never a garbage geometry.
///
/// The OEM-ID check is NEW relative to the code this was extracted from: <c>MftDeletedCollector</c>
/// previously assumed NTFS without checking, so on a FAT32/exFAT/ReFS volume it read the FAT BPB's
/// unrelated fields as an MFT location and walked garbage. Both callers now reject non-NTFS cleanly.
/// </summary>
/// <param name="BytesPerSector">BPB bytes-per-sector (offset 0x0B).</param>
/// <param name="SectorsPerCluster">BPB sectors-per-cluster (offset 0x0D).</param>
/// <param name="BytesPerCluster">Product of the two above — the volume's allocation unit.</param>
/// <param name="MftLcn">Logical cluster number where <c>$MFT</c> starts (offset 0x30).</param>
/// <param name="RecordSize">Size in bytes of one FILE record (derived from offset 0x40).</param>
/// <param name="TotalSectors">BPB total sectors (offset 0x28), 0 when absent/negative/unreadable. Parsed
/// leniently (never fails the whole boot sector) because every pre-existing caller's synthetic fixture
/// leaves this field zeroed; <see cref="ForenSight.Modules.Common.AllocationMap"/> is the only consumer
/// that range-checks it, against the volume's own actual length.</param>
internal sealed record NtfsBootSector(
    int BytesPerSector,
    int SectorsPerCluster,
    long BytesPerCluster,
    long MftLcn,
    int RecordSize,
    long TotalSectors = 0)
{
    /// <summary>The OEM ID an NTFS $Boot carries at offset 0x03 — literally "NTFS" plus four spaces.</summary>
    private static ReadOnlySpan<byte> NtfsOemId => "NTFS    "u8;

    /// <summary>Parse sector 0. Returns null if the buffer is short, is not NTFS, or carries a
    /// geometry outside sane bounds.</summary>
    public static NtfsBootSector? TryParse(ReadOnlySpan<byte> boot)
    {
        if (boot.Length < 0x50)
            return null;
        if (!boot.Slice(0x03, 8).SequenceEqual(NtfsOemId))
            return null;

        int bytesPerSector = BinaryPrimitives.ReadUInt16LittleEndian(boot[0x0B..]);
        int sectorsPerCluster = boot[0x0D];
        if (bytesPerSector == 0 || sectorsPerCluster == 0)
            return null;
        long bytesPerCluster = (long)bytesPerSector * sectorsPerCluster;

        // Bound the $MFT LCN here, at the single shared gate, because EVERY consumer multiplies it by
        // the cluster size to get a byte offset (WindowsRawVolumeReader.MftDataRuns,
        // MftDeletedCollector.ReadMft) and that product is unchecked. long.MaxValue/2 * 4096 wraps to
        // a small NEGATIVE offset, which today only fails by accident inside a caught exception.
        long mftLcn = BinaryPrimitives.ReadInt64LittleEndian(boot[0x30..]);
        if (mftLcn < 0 || mftLcn > long.MaxValue / bytesPerCluster)
            return null;

        // Record size: clusters-per-record if the signed byte is positive; 2^(-v) bytes if negative
        // (the usual encoding — 0xF6 = -10 → 1024 bytes).
        //
        // The exponent MUST be bounded BEFORE the shift. .NET masks a `long` shift count to six bits
        // (mod 64), so an unbounded exponent wraps into a small one whose result lands inside the
        // range check below and is accepted as a legitimate record size: 0xB8 (72) → 72%64=8 → 256;
        // 0xB0 (80) → 65536; 0xAC (84) → 1048576. The range check alone does NOT catch these; see
        // NtfsBootSectorTests.Rejects_shift_exponents_that_wrap_into_a_plausible_record_size.
        sbyte perRecord = unchecked((sbyte)boot[0x40]);
        if (perRecord < 0 && (-perRecord is < 8 or > 20))
            return null;
        long recordSize = perRecord >= 0 ? perRecord * bytesPerCluster : 1L << -perRecord;
        if (recordSize is < 256 or > (1 << 20))
            return null;

        long totalSectors = boot.Length >= 0x30 ? BinaryPrimitives.ReadInt64LittleEndian(boot[0x28..]) : 0;
        if (totalSectors < 0) totalSectors = 0; // corrupt/negative — "unknown", not a reason to refuse the boot sector

        return new NtfsBootSector(bytesPerSector, sectorsPerCluster, bytesPerCluster, mftLcn, (int)recordSize, totalSectors);
    }
}
