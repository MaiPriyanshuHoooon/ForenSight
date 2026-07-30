using System.Buffers.Binary;
using System.Text;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// NTFS $Boot geometry parser (Gateway #15 §6.2 raw-volume reader foundation). Exercises the pure
/// function against a synthetic sector 0 — never real case data. The non-NTFS rejection path is the
/// gap this helper was extracted to close: before it, MftDeletedCollector assumed NTFS and read a
/// FAT32 BPB as an MFT location.
/// </summary>
public sealed class NtfsBootSectorTests
{
    /// <summary>A synthetic NTFS $Boot: 512 B/sector, 8 sectors/cluster (4 KiB clusters),
    /// $MFT at LCN 786432, 0xF6 = -10 → 1024-byte FILE records — the ordinary real-world layout.</summary>
    private static byte[] NtfsBoot()
    {
        var boot = new byte[512];
        boot[0] = 0xEB; boot[1] = 0x52; boot[2] = 0x90;                  // jump instruction
        Encoding.ASCII.GetBytes("NTFS    ").CopyTo(boot, 0x03);          // OEM ID
        BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x0B), 512);
        boot[0x0D] = 8;
        BinaryPrimitives.WriteInt64LittleEndian(boot.AsSpan(0x30), 786432);
        boot[0x40] = 0xF6;
        return boot;
    }

    [Fact]
    public void Parses_a_real_shaped_ntfs_boot_sector()
    {
        var geo = NtfsBootSector.TryParse(NtfsBoot());

        Assert.NotNull(geo);
        Assert.Equal(512, geo!.BytesPerSector);
        Assert.Equal(8, geo.SectorsPerCluster);
        Assert.Equal(4096, geo.BytesPerCluster);
        Assert.Equal(786432, geo.MftLcn);
        Assert.Equal(1024, geo.RecordSize);   // 2^10 from the negative encoding
    }

    [Fact]
    public void Positive_clusters_per_record_encoding_is_multiplied_not_shifted()
    {
        var boot = NtfsBoot();
        boot[0x40] = 1;                        // 1 cluster per record → 4096 bytes
        Assert.Equal(4096, NtfsBootSector.TryParse(boot)!.RecordSize);
    }

    [Fact]
    public void Rejects_a_fat32_boot_sector_instead_of_misreading_it()
    {
        // The exact gap this helper closes: a FAT32 BPB has plausible bytes at 0x0B/0x0D/0x30/0x40
        // that are NOT an MFT location. Only the OEM ID distinguishes it.
        var boot = NtfsBoot();
        Encoding.ASCII.GetBytes("MSDOS5.0").CopyTo(boot, 0x03);
        Assert.Null(NtfsBootSector.TryParse(boot));

        Encoding.ASCII.GetBytes("EXFAT   ").CopyTo(boot, 0x03);
        Assert.Null(NtfsBootSector.TryParse(boot));
    }

    [Theory]
    [InlineData(0x0B, 0)]      // zero bytes-per-sector
    [InlineData(0x0D, 0)]      // zero sectors-per-cluster
    public void Rejects_zeroed_geometry(int offset, byte value)
    {
        var boot = NtfsBoot();
        boot[offset] = value;
        boot[offset + 1] = value;
        Assert.Null(NtfsBootSector.TryParse(boot));
    }

    /// <summary>
    /// The pre-shift exponent guard. .NET masks a `long` shift count to SIX bits (mod 64), so these
    /// exponents wrap to small ones whose `1L &lt;&lt; exp` lands INSIDE the 256..1MiB range check and
    /// would be accepted as a legitimate record size:
    ///   0xB8 = exp 72 -> 72 % 64 =  8 ->     256  (passes the range check)
    ///   0xB0 = exp 80 -> 80 % 64 = 16 ->   65536  (passes)
    ///   0xAC = exp 84 -> 84 % 64 = 20 -> 1048576  (passes)
    /// Delete the guard in NtfsBootSector and these three go red — which is the whole point.
    /// (0xD8/exp 40 is NOT a valid case here: 1L &lt;&lt; 40 is 1099511627776, which the range check
    /// rejects on its own, so it would pass with or without the guard.)
    /// </summary>
    [Theory]
    [InlineData(0xB8)]
    [InlineData(0xB0)]
    [InlineData(0xAC)]
    public void Rejects_shift_exponents_that_wrap_into_a_plausible_record_size(int clustersPerRecordByte)
    {
        var boot = NtfsBoot();
        boot[0x40] = (byte)clustersPerRecordByte;
        Assert.Null(NtfsBootSector.TryParse(boot));
    }

    [Fact]
    public void Rejects_an_out_of_range_mft_lcn_and_a_short_buffer()
    {
        var boot = NtfsBoot();
        BinaryPrimitives.WriteInt64LittleEndian(boot.AsSpan(0x30), -1);
        Assert.Null(NtfsBootSector.TryParse(boot));

        // Every consumer multiplies MftLcn by the cluster size to get a byte offset. long.MaxValue/2
        // times 4096 wraps to a small NEGATIVE offset, so the bound belongs at this shared gate.
        BinaryPrimitives.WriteInt64LittleEndian(boot.AsSpan(0x30), long.MaxValue / 2);
        Assert.Null(NtfsBootSector.TryParse(boot));

        Assert.Null(NtfsBootSector.TryParse(NtfsBoot().AsSpan(0, 0x40)));
    }
}
