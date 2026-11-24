using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;
using MFT;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 amendment W8 (docs/decisions/filesystem-system-artifacts-page-hibernation-
/// amendment.md §8.3): pagefile.sys/hiberfil.sys/swapfile.sys, Option B (metadata Live / raw export
/// Lab, opt-in). Never real case data — every record/registry value/volume here is synthetic.
///
/// Most logic is factored into small <c>internal static</c> PURE functions and tested directly
/// (mirrors <c>MftParentChainTests</c>/<c>WindowsArtifactsPhase1cTests</c>). The one genuinely new
/// CAPABILITY this amendment adds — <see cref="WindowsRawVolumeReader.OpenFileStream"/> streaming past
/// the 256 MB cap — is proven end to end against a synthetic in-memory volume via
/// <see cref="WindowsRawVolumeReader.ForTesting"/> (a test-only construction path that bypasses
/// <see cref="WindowsRawVolumeReader.TryOpen"/>'s OS/elevation/$Boot-parse gates), rather than left
/// unverified until a real host — code review correctly flagged the earlier version of this suite for
/// leaving exactly that capability untested.
/// </summary>
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class WindowsArtifactsPageHibernationTests
{
    // outputDirectory defaults to the system temp ROOT — fine for every test that never reaches the
    // write path (the gates all return before Directory.CreateDirectory runs). Any test that DOES
    // reach the write path passes its own isolated, cleaned-up directory (see IsolatedOutputDir below)
    // rather than littering "memory-artifacts/" into the shared system temp root.
    private static CollectionContext NewContext(
        HostOs os, bool labMode = false, bool recoverMemorySwapFiles = false, string? outputDirectory = null) => new()
    {
        TargetPath = "C:",
        OutputDirectory = outputDirectory ?? Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = os,
        LabMode = labMode,
        RecoverMemorySwapFilesOptIn = recoverMemorySwapFiles,
    };

    /// <summary>A per-test isolated output directory, deleted on Dispose — F6 test hygiene: the first
    /// test to actually reach the write path (Directory.CreateDirectory/.partial/File.Move) would
    /// otherwise create "memory-artifacts/" directly under the shared system temp root.</summary>
    private sealed class IsolatedOutputDir : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "w8-export-test-" + Guid.NewGuid().ToString("N"));
        public IsolatedOutputDir() => Directory.CreateDirectory(Path);
        public void Dispose() { try { Directory.Delete(Path, recursive: true); } catch { /* best-effort test cleanup */ } }
    }

    // ================================================================================================
    // DecodeMultiString / ParsePagingFiles — registry PagingFiles parsing
    // ================================================================================================

    private static byte[] MultiSzBytes(params string[] entries)
    {
        using var ms = new MemoryStream();
        foreach (var e in entries)
        {
            var bytes = Encoding.Unicode.GetBytes(e);
            ms.Write(bytes, 0, bytes.Length);
            ms.Write(new byte[] { 0, 0 }, 0, 2); // per-entry NUL terminator
        }
        ms.Write(new byte[] { 0, 0 }, 0, 2); // final empty-string terminator (standard REG_MULTI_SZ shape)
        return ms.ToArray();
    }

    [Fact]
    public void DecodeMultiString_SingleEntry_ReturnsThatOneString()
    {
        var raw = MultiSzBytes(@"?:\pagefile.sys");

        var decoded = PageHibernationFilesCollector.DecodeMultiString(raw);

        Assert.Equal(new[] { @"?:\pagefile.sys" }, decoded);
    }

    [Fact]
    public void DecodeMultiString_MultipleEntries_KeepsEachEntrySeparate()
    {
        // The exact case KeyValue.ValueData gets WRONG in EZ Registry 2026.5.0: its RegMultiSz decode
        // joins every entry with a single space, losing the boundary between two configured pagefiles.
        // ValueDataRaw + this decoder preserve it.
        var raw = MultiSzBytes(@"C:\pagefile.sys 512 1024", @"D:\pagefile.sys 256 256");

        var decoded = PageHibernationFilesCollector.DecodeMultiString(raw);

        Assert.Equal(new[] { @"C:\pagefile.sys 512 1024", @"D:\pagefile.sys 256 256" }, decoded);
    }

    [Fact]
    public void DecodeMultiString_NullOrEmpty_ReturnsEmptyNotThrow()
    {
        Assert.Empty(PageHibernationFilesCollector.DecodeMultiString(null));
        Assert.Empty(PageHibernationFilesCollector.DecodeMultiString(Array.Empty<byte>()));
    }

    [Fact]
    public void ParsePagingFiles_SystemManagedPlaceholder_ResolvesToBootDriveWithNoSizes()
    {
        // Real-host measured value (2026-09-07): the LITERAL registry value is "?:\pagefile.sys" with
        // NO trailing size tokens at all — the DEFAULT configuration on a stock Windows install, not
        // an edge case. A naive drive-letter read of "?:" would get the nonsense drive "?".
        var entries = PageHibernationFilesCollector.ParsePagingFiles(new[] { @"?:\pagefile.sys" }, bootDrive: "C");

        var entry = Assert.Single(entries);
        Assert.True(entry.SystemManaged);
        Assert.Equal("C", entry.DriveLetter);
        Assert.Equal(@"?:\pagefile.sys", entry.RawPath);
    }

    [Fact]
    public void ParsePagingFiles_ExplicitPathWithSizes_ResolvesItsOwnDriveLetter()
    {
        var entries = PageHibernationFilesCollector.ParsePagingFiles(new[] { @"D:\pagefile.sys 512 1024" }, bootDrive: "C");

        var entry = Assert.Single(entries);
        Assert.False(entry.SystemManaged);
        Assert.Equal("D", entry.DriveLetter);
        Assert.Equal(@"D:\pagefile.sys", entry.RawPath);
    }

    [Fact]
    public void ParsePagingFiles_MultipleEntries_MultiVolumeConfig_KeepsBothDistinct()
    {
        var entries = PageHibernationFilesCollector.ParsePagingFiles(
            new[] { @"?:\pagefile.sys", @"D:\pagefile.sys 256 256" }, bootDrive: "C");

        Assert.Equal(2, entries.Count);
        Assert.Equal("C", entries[0].DriveLetter);
        Assert.True(entries[0].SystemManaged);
        Assert.Equal("D", entries[1].DriveLetter);
        Assert.False(entries[1].SystemManaged);
    }

    [Fact]
    public void ParsePagingFiles_EmptyOrWhitespaceEntries_AreSkippedNotThrown()
    {
        var entries = PageHibernationFilesCollector.ParsePagingFiles(new[] { "", "   " }, bootDrive: "C");

        Assert.Empty(entries);
    }

    [Fact]
    public void ParsePagingFiles_UnparseablePathWithNoColon_DegradesToNullDriveRatherThanThrow()
    {
        var entries = PageHibernationFilesCollector.ParsePagingFiles(new[] { "garbage-not-a-path" }, bootDrive: "C");

        var entry = Assert.Single(entries);
        Assert.False(entry.SystemManaged);
        Assert.Null(entry.DriveLetter);
    }

    // ================================================================================================
    // ResolveBootDrive — finding 5: the BOOT drive, independent of --target
    // ================================================================================================

    [Fact]
    public void ResolveBootDrive_UsesTheHostsOwnWindowsDirectory_NotTheTarget()
    {
        // triage scan --target D: on a host that boots from C: must still resolve hiberfil.sys/
        // swapfile.sys to C:, never fabricate them on the scanned (non-boot) volume.
        Assert.Equal("C", PageHibernationFilesCollector.ResolveBootDrive(@"C:\Windows", targetPath: "D:"));
    }

    [Fact]
    public void ResolveBootDrive_UnresolvableHostWindowsDir_FallsBackToTargetDrive()
    {
        // Environment.GetFolderPath(SpecialFolder.Windows) returns "" off Windows (this suite's own
        // test/dev hosts) — must degrade to the target's own drive rather than produce a garbage volume.
        Assert.Equal("C", PageHibernationFilesCollector.ResolveBootDrive(string.Empty, targetPath: "C:"));
    }

    [Fact]
    public void ResolveBootDrive_NeitherResolves_FallsBackToC()
    {
        Assert.Equal("C", PageHibernationFilesCollector.ResolveBootDrive(string.Empty, targetPath: null));
    }

    // ================================================================================================
    // EvaluateVolumeMatch — finding 5: the not-checked guard must be reachable
    // ================================================================================================

    private static PageHibernationFilesCollector.CandidateFile BootAnchored(string volume) =>
        new("hiberfil.sys", $@"{volume}:\hiberfil.sys", volume, ConfiguredViaRegistry: false, BootVolumeAnchored: true);

    private static PageHibernationFilesCollector.CandidateFile ExplicitDrivePagefile(string volume) =>
        new("pagefile.sys", $@"{volume}:\pagefile.sys", volume, ConfiguredViaRegistry: true, BootVolumeAnchored: false);

    [Fact]
    public void EvaluateVolumeMatch_BootAnchored_ScannedVolumeIsTheBootVolume_SameVolume()
    {
        var (same, reason) = PageHibernationFilesCollector.EvaluateVolumeMatch(BootAnchored("C"), isBootVolumeScanned: true, scannedDrive: "C");

        Assert.True(same);
        Assert.Null(reason);
    }

    [Fact]
    public void EvaluateVolumeMatch_BootAnchored_ScannedVolumeIsNotTheBootVolume_NotChecked()
    {
        // The exact regression finding 5 named: before the fix, "boot drive" WAS "scanned drive" by
        // construction, so this branch could never fire even when the scanned target genuinely was
        // not the boot volume (e.g. `triage scan --target D:` on a host that boots from C:).
        var (same, reason) = PageHibernationFilesCollector.EvaluateVolumeMatch(BootAnchored("C"), isBootVolumeScanned: false, scannedDrive: "D");

        Assert.False(same);
        Assert.NotNull(reason);
    }

    [Fact]
    public void EvaluateVolumeMatch_ExplicitDrivePagefile_MatchesScannedDrive_SameVolume()
    {
        var (same, reason) = PageHibernationFilesCollector.EvaluateVolumeMatch(ExplicitDrivePagefile("D"), isBootVolumeScanned: false, scannedDrive: "D");

        Assert.True(same);
        Assert.Null(reason);
    }

    [Fact]
    public void EvaluateVolumeMatch_ExplicitDrivePagefile_DoesNotMatchScannedDrive_NotChecked()
    {
        var (same, reason) = PageHibernationFilesCollector.EvaluateVolumeMatch(ExplicitDrivePagefile("D"), isBootVolumeScanned: true, scannedDrive: "C");

        Assert.False(same);
        Assert.NotNull(reason);
    }

    // ================================================================================================
    // DiscrepancyNote — §Q5 HibernateEnabled-vs-file-presence cross-check (pure decision)
    // ================================================================================================

    [Fact]
    public void DiscrepancyNote_EnabledAndFilePresent_FiresNothing()
    {
        Assert.Null(PageHibernationFilesCollector.DiscrepancyNote(hibernateEnabled: true, sizeBytesOnScannedVolume: 2_000_000_000));
    }

    [Fact]
    public void DiscrepancyNote_EnabledButFileAbsent_Fires()
    {
        Assert.NotNull(PageHibernationFilesCollector.DiscrepancyNote(hibernateEnabled: true, sizeBytesOnScannedVolume: null));
    }

    [Fact]
    public void DiscrepancyNote_EnabledButFileNearZero_Fires()
    {
        Assert.NotNull(PageHibernationFilesCollector.DiscrepancyNote(hibernateEnabled: true, sizeBytesOnScannedVolume: 1024));
    }

    [Fact]
    public void DiscrepancyNote_DisabledAndAbsent_FiresNothing_ExpectedState()
    {
        Assert.Null(PageHibernationFilesCollector.DiscrepancyNote(hibernateEnabled: false, sizeBytesOnScannedVolume: null));
    }

    [Fact]
    public void DiscrepancyNote_RegistryValueAbsent_FiresNothing_NeverReadAsDisabled()
    {
        // The real-host correction this test locks in: HibernateEnabled was measured ABSENT on a host
        // where hibernation was fully available and hiberfil.sys was present (1.7 GB). Absent must be
        // "not confirmed", never treated as 0/disabled — treating it as disabled here would have fired
        // a false "hibernation disabled but hiberfil.sys exists" anomaly on a totally normal machine.
        Assert.Null(PageHibernationFilesCollector.DiscrepancyNote(hibernateEnabled: null, sizeBytesOnScannedVolume: null));
        Assert.Null(PageHibernationFilesCollector.DiscrepancyNote(hibernateEnabled: null, sizeBytesOnScannedVolume: 1_700_000_000));
    }

    // ================================================================================================
    // Synthetic FILE-record / NTFS $DATA byte-layout builders — shared by the tests below
    // ================================================================================================

    /// <summary>NTFS data-run encoding: a header nibble-pair (length-field byte count, offset-field
    /// byte count) then the length (unsigned LE) and the offset (signed LE delta from the previous
    /// real LCN, empty for a sparse run). Matches both parsers this suite ships
    /// (<c>MftDeletedCollector.DecodeDataRuns</c> and EZ's <c>NonResidentData</c>) — they agree on this
    /// format exactly, per NTFS's own on-disk spec.</summary>
    private static byte[] EncodeDataRun(ulong length, long offsetDelta)
    {
        var lengthBytes = MinimalUnsignedLeBytes(length);
        var offsetBytes = offsetDelta == 0 ? Array.Empty<byte>() : MinimalSignedLeBytes(offsetDelta);
        var result = new byte[1 + lengthBytes.Length + offsetBytes.Length];
        result[0] = (byte)((offsetBytes.Length << 4) | lengthBytes.Length);
        lengthBytes.CopyTo(result, 1);
        offsetBytes.CopyTo(result, 1 + lengthBytes.Length);
        return result;
    }

    private static byte[] MinimalUnsignedLeBytes(ulong value)
    {
        if (value == 0) return new byte[] { 0 };
        var bytes = new List<byte>();
        while (value != 0) { bytes.Add((byte)(value & 0xFF)); value >>= 8; }
        return bytes.ToArray();
    }

    private static byte[] MinimalSignedLeBytes(long value)
    {
        var bytes = new List<byte>();
        while (true)
        {
            bytes.Add((byte)(value & 0xFF));
            var last = bytes[^1];
            value >>= 8;
            if ((value == 0 && (last & 0x80) == 0) || (value == -1 && (last & 0x80) != 0))
                break;
        }
        return bytes.ToArray();
    }

    private static byte[] EncodeDataRuns(params (ulong Length, long OffsetDelta)[] runs)
    {
        using var ms = new MemoryStream();
        foreach (var (length, offsetDelta) in runs)
            ms.Write(EncodeDataRun(length, offsetDelta));
        ms.WriteByte(0); // terminator
        return ms.ToArray();
    }

    /// <summary>A non-resident $DATA attribute — the shared 64-byte header layout both this suite's
    /// parsers (hand-rolled <c>MftDeletedCollector</c> and EZ's <c>MFT.Attributes.NonResidentData</c>)
    /// read identically (run-list offset @0x20, allocated/actual/initialized size @0x28/0x30/0x38 —
    /// confirmed by decompiling MFT.dll 2026.5.1).</summary>
    private static byte[] BuildNonResidentDataAttribute(
        long startVcn, long endVcn, long allocatedSize, long actualSize, long initializedSize, byte[] runBytes)
    {
        const int headerLen = 64;
        var padded = (headerLen + runBytes.Length + 7) & ~7;
        var attr = new byte[padded];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x80); // $DATA
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)padded);
        attr[8] = 1; // non-resident
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(16), startVcn);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(24), endVcn);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(32), headerLen); // run list offset
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(40), allocatedSize);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(48), actualSize);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(56), initializedSize);
        runBytes.CopyTo(attr.AsSpan(headerLen));
        return attr;
    }

    private static byte[] BuildResidentDataAttribute(byte[] body)
    {
        var attr = new byte[Math.Max((24 + body.Length + 7) & ~7, 24)];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x80);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)attr.Length);
        attr[8] = 0; // resident
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), (uint)body.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), 24);
        body.CopyTo(attr.AsSpan(24));
        return attr;
    }

    private static byte[] BuildStandardInfoAttribute(long created, long modified)
    {
        var attr = new byte[72];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x10);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), 72);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), 48);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), 24);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(24), created);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(32), modified);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(40), created);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(48), created);
        return attr;
    }

    private static byte[] BuildFileNameAttribute(string fileName, long parentRecord)
    {
        var nameBytes = Encoding.Unicode.GetBytes(fileName);
        int fnContent = 66 + nameBytes.Length;
        int fnLen = (24 + fnContent + 7) & ~7;
        var attr = new byte[fnLen];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x30);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)fnLen);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), (uint)fnContent);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), 24);
        const int c = 24;
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(c), parentRecord);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(c + 40), 4096); // FN allocated size
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(c + 48), 1234); // FN real size (fallback only)
        attr[c + 64] = (byte)fileName.Length;
        attr[c + 65] = 1; // Win32 namespace
        nameBytes.CopyTo(attr.AsSpan(c + 66));
        return attr;
    }

    /// <summary>A synthetic 1024-byte NTFS FILE record: header + fixup (USN=0x0001, the same shape
    /// every synthetic-record test in this suite uses) + whatever attributes are supplied + end
    /// marker. <paramref name="entryNumber"/> is written to offset 0x2C — confirmed via decompilation
    /// to be exactly where EZ's <c>FileRecord.EntryNumber</c> reads it FROM THE RECORD'S OWN BYTES
    /// (not derived from stream position), which is why a hand-built $MFT stream can assign entry
    /// numbers however it likes.</summary>
    private static byte[] BuildRecordShell(uint entryNumber, bool isDirectory, params byte[][] attributes)
    {
        var rec = new byte[1024];
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x04), 0x30); // USA offset
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x06), 3);    // USA count
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x14), 0x38); // first attribute offset
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x16), (ushort)(0x01 | (isDirectory ? 0x02 : 0x00)));
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x1C), 1024); // allocated (record) size
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x2C), entryNumber);

        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x30), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x32), 0xAAAA);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x34), 0xBBBB);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(510), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(1022), 0x0001);

        var p = 0x38;
        foreach (var attr in attributes)
        {
            attr.CopyTo(rec.AsSpan(p));
            p += attr.Length;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x18), (uint)(p + 4));
        return rec;
    }

    /// <summary>A minimal synthetic volume holding exactly one named file at the volume root (parent
    /// entry 5, matching WindowsRawVolumeReader.RootDirectory) — the shared shape behind the write-path
    /// tests (F6): callers only vary the $DATA attribute, so a small resident body proves the write
    /// path with real, hashable bytes, while a mostly-sparse non-resident $DATA can declare an
    /// arbitrarily large ActualSize (for the free-space-refusal test) without needing a backing buffer
    /// anywhere near that size.</summary>
    /// <param name="extraRegions">Additional (volumeOffset, bytes) pairs to place on the backing
    /// volume — used for a small NON-RESIDENT $DATA whose real content lives outside the 1024-byte
    /// FILE record. Deliberately NOT used for resident content beyond a few dozen bytes: the record's
    /// own NTFS update-sequence fixup reserves the LAST 2 BYTES OF EACH 512-BYTE SECTOR (offsets 510-511,
    /// 1022-1023) for its USN placeholder — a resident body large enough to span that boundary has those
    /// 2 bytes silently replaced by the fixup's restored "original" value on read-back, corrupting
    /// exactly those bytes. A non-resident attribute's header is small (64 bytes) and never approaches
    /// the boundary, so real content of any size is safest placed there instead.</param>
    private static WindowsRawVolumeReader BuildVolumeWithSingleFile(
        string fileName, byte[] dataAttribute, params (long VolumeOffset, byte[] Bytes)[] extraRegions)
    {
        const int bytesPerSector = 512, bytesPerCluster = 4096, recordSize = 1024;
        const long mftLcn = 2;

        var fileRecord = BuildRecordShell(24, isDirectory: false,
            BuildStandardInfoAttribute(DateTime.UtcNow.ToFileTimeUtc(), DateTime.UtcNow.ToFileTimeUtc()),
            BuildFileNameAttribute(fileName, parentRecord: 5),
            dataAttribute);
        var mftData = BuildNonResidentDataAttribute(0, 0, bytesPerCluster, bytesPerCluster, bytesPerCluster, EncodeDataRuns((1, mftLcn)));
        var mftRecord = BuildRecordShell(0, isDirectory: false, mftData);

        var minSize = (mftLcn + 1) * bytesPerCluster;
        var neededSize = extraRegions.Select(r => r.VolumeOffset + r.Bytes.Length).DefaultIfEmpty(0).Max();
        var volume = new byte[Math.Max(minSize, neededSize)];
        Array.Copy(mftRecord, 0, volume, mftLcn * bytesPerCluster, mftRecord.Length);
        Array.Copy(fileRecord, 0, volume, mftLcn * bytesPerCluster + recordSize, fileRecord.Length);
        foreach (var (offset, bytes) in extraRegions)
            Array.Copy(bytes, 0, volume, offset, bytes.Length);

        var geometry = new NtfsBootSector(bytesPerSector, bytesPerCluster / bytesPerSector, bytesPerCluster, mftLcn, recordSize);
        return WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry);
    }

    // ================================================================================================
    // Export write path (F1/F2/F4/F6, security audit) — drives the REAL .partial/Move/hash machinery
    // over a synthetic volume, not just the early-return gates.
    // ================================================================================================

    /// <summary>An explicit-drive candidate resolution, sidestepping ResolveCandidates' real SYSTEM-
    /// hive read AND IsTargetHostBootVolume's OS-branching (which always answers "not the boot volume"
    /// on this suite's own non-Windows test host, since Environment.GetFolderPath(SpecialFolder.Windows)
    /// returns "" there — a limitation of the TEST HOST, not the collector, and irrelevant to what F6
    /// actually needs verified: the write path itself). BootVolumeAnchored: false + a Volume matching
    /// the context's own TargetPath drive is enough for EvaluateVolumeMatch's plain string-compare
    /// branch to declare a match on any host.</summary>
    private static PageHibernationFilesCollector.CandidateResolution SingleExplicitDriveCandidate(string fileName, string volume = "C") =>
        new(new[] { new PageHibernationFilesCollector.CandidateFile(
            fileName, $@"{volume}:\{fileName}", volume, ConfiguredViaRegistry: true, BootVolumeAnchored: false) },
            HibernateEnabled: null);

    [Fact]
    public void ExportCollector_SuccessfulExport_WritesCompleteFile_HashesCorrectly_NoPartialLeftBehind()
    {
        using var outputDir = new IsolatedOutputDir();
        var content = new byte[500];
        new Random(7).NextBytes(content);
        // Non-resident, not resident: a resident body this size would straddle the FILE record's own
        // update-sequence fixup boundary at byte 510 (see BuildVolumeWithSingleFile's remarks) — real
        // content living outside the 1024-byte record sidesteps that entirely, exactly like a genuine
        // multi-KB pagefile.sys always does on a real volume.
        const long contentLcn = 10;
        var dataAttr = BuildNonResidentDataAttribute(
            startVcn: 0, endVcn: 0, allocatedSize: 4096, actualSize: content.Length, initializedSize: content.Length,
            EncodeDataRuns((1, contentLcn)));
        using var reader = BuildVolumeWithSingleFile("pagefile.sys", dataAttr, (contentLcn * 4096, content));
        var ctx = NewContext(HostOs.Windows, labMode: true, recoverMemorySwapFiles: true, outputDirectory: outputDir.Path);

        var facts = PageHibernationExportCollector.Collect(
            "windows.artifacts.lab", ctx, reader, CancellationToken.None, SingleExplicitDriveCandidate("pagefile.sys"));

        var fact = Assert.Single(facts);
        Assert.Equal("pagefile.sys", fact.Fields["file_name"]);
        Assert.Equal(content.LongLength.ToString(), fact.Fields["byte_count"]);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant(), fact.Fields["sha256"]);
        Assert.Equal(Path.Combine("memory-artifacts", "pagefile.sys"), fact.Fields["exported_relative_path"]);
        // F2: the resolved path is now part of the record, not hidden behind the fixed file_name.
        Assert.EndsWith("PAGEFILE.SYS", fact.Fields["source_path"]!.ToUpperInvariant());

        var exportedPath = Path.Combine(outputDir.Path, "memory-artifacts", "pagefile.sys");
        Assert.True(File.Exists(exportedPath));
        Assert.Equal(content, File.ReadAllBytes(exportedPath));
        Assert.False(File.Exists(exportedPath + ".partial"));
    }

    [Fact]
    public void ExportCollector_InsufficientFreeSpace_RefusesBeforeWritingAndLeavesNoPartial()
    {
        using var outputDir = new IsolatedOutputDir();
        // 100 TB, almost entirely one sparse run — exceeds any real test machine's free space without
        // needing a backing buffer anywhere near that size (§8.3: "pre-flight free-space refusal ...
        // never partially writes a file").
        const long hugeSize = 100_000_000_000_000L;
        const long hugeClusters = hugeSize / 4096;
        var dataAttr = BuildNonResidentDataAttribute(
            startVcn: 0, endVcn: hugeClusters - 1, allocatedSize: hugeSize, actualSize: hugeSize, initializedSize: hugeSize,
            EncodeDataRuns(((ulong)hugeClusters, 0)));
        using var reader = BuildVolumeWithSingleFile("pagefile.sys", dataAttr);
        var ctx = NewContext(HostOs.Windows, labMode: true, recoverMemorySwapFiles: true, outputDirectory: outputDir.Path);

        var facts = PageHibernationExportCollector.Collect(
            "windows.artifacts.lab", ctx, reader, CancellationToken.None, SingleExplicitDriveCandidate("pagefile.sys"));

        var refusal = Assert.Single(facts);
        Assert.Contains("Insufficient free space", refusal.Fields["export_refused_reason"]);

        var exportDir = Path.Combine(outputDir.Path, "memory-artifacts");
        Assert.False(Directory.Exists(exportDir) && Directory.EnumerateFileSystemEntries(exportDir).Any(),
            "the pre-flight refusal must not create any file — partial or otherwise");
    }

    [Fact]
    public void ExportCollector_RecordsSameVolumeAsTargetDisclosure_OnceBeforeAnyCandidate()
    {
        // F1: this suite's own test/dev host is not Windows, so WindowsVolumeIdentity's volume-GUID
        // resolution always answers "undeterminable" here — which is itself the correct, disclosed
        // state (never silently assumed off-target). The true/false branches are exercised on the
        // real Windows VM (main session's job); this proves the disclosure ALWAYS fires, once, before
        // any per-candidate work.
        using var outputDir = new IsolatedOutputDir();
        using var reader = BuildVolumeWithSingleFile("pagefile.sys", BuildResidentDataAttribute(new byte[] { 1, 2, 3 }));
        var ctx = NewContext(HostOs.Windows, labMode: true, recoverMemorySwapFiles: true, outputDirectory: outputDir.Path);

        PageHibernationExportCollector.Collect(
            "windows.artifacts.lab", ctx, reader, CancellationToken.None, SingleExplicitDriveCandidate("pagefile.sys"));

        Assert.Contains(ctx.Footprint.Snapshot(), e =>
            e.Detail.Contains("--output", StringComparison.Ordinal) &&
            e.Detail.Contains("same volume", StringComparison.OrdinalIgnoreCase));
    }

    // ================================================================================================
    // ExportFileName — multi-volume disambiguated naming (F6: previously untested)
    // ================================================================================================

    private static PageHibernationFilesCollector.CandidateFile PagefileCandidate(string volume) =>
        new("pagefile.sys", $@"{volume}:\pagefile.sys", volume, ConfiguredViaRegistry: true, BootVolumeAnchored: false);

    [Fact]
    public void ExportFileName_SingleCandidate_UsesThePlainName()
    {
        Assert.Equal("pagefile.sys", PageHibernationExportCollector.ExportFileName(PagefileCandidate("C"), candidatesWithSameName: 1));
    }

    [Fact]
    public void ExportFileName_MultipleCandidates_DisambiguatesByVolume()
    {
        Assert.Equal("pagefile-C.sys", PageHibernationExportCollector.ExportFileName(PagefileCandidate("C"), candidatesWithSameName: 2));
        Assert.Equal("pagefile-D.sys", PageHibernationExportCollector.ExportFileName(PagefileCandidate("D"), candidatesWithSameName: 2));
    }

    // ================================================================================================
    // TryResolveMetadata — Live-tier size/MACB extraction from a synthetic $MFT FILE record
    // ================================================================================================

    [Fact]
    public void TryResolveMetadata_ResidentDataAndStandardInformation_ExtractsSizeAndMacbNoContentRead()
    {
        var created = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
        var modified = new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
        var bytes = BuildRecordShell(24, isDirectory: false,
            BuildStandardInfoAttribute(created, modified),
            BuildFileNameAttribute("pagefile.sys", parentRecord: 5),
            BuildResidentDataAttribute(Encoding.ASCII.GetBytes("0123456789"))); // 10-byte body
        var record = new FileRecord(bytes, 0, recoverFromSlack: false);

        var metadata = WindowsRawVolumeReader.ToFileRecordMetadata(record);

        Assert.Equal(10, metadata.SizeBytes);
        Assert.Equal(DateTime.FromFileTimeUtc(created), metadata.CreatedUtc!.Value.UtcDateTime);
        Assert.Equal(DateTime.FromFileTimeUtc(modified), metadata.ModifiedUtc!.Value.UtcDateTime);
    }

    [Fact]
    public void TryResolveMetadata_DirectoryRecord_SizeIsZero()
    {
        var t = DateTime.UtcNow.ToFileTimeUtc();
        var bytes = BuildRecordShell(5, isDirectory: true,
            BuildStandardInfoAttribute(t, t),
            BuildFileNameAttribute("Documents", parentRecord: 5));
        var record = new FileRecord(bytes, 0, recoverFromSlack: false);

        var metadata = WindowsRawVolumeReader.ToFileRecordMetadata(record);

        Assert.Equal(0, metadata.SizeBytes);
    }

    // ================================================================================================
    // OpenFileStream — the load-bearing new capability: a synthetic multi-run non-resident $DATA
    // exceeding 256 MB, including a huge sparse run, over a synthetic in-memory volume
    // (WindowsRawVolumeReader.ForTesting bypasses TryOpen's OS/elevation/$Boot gates entirely).
    // ================================================================================================

    [Fact]
    public void OpenFileStream_MultiRunNonResidentDataPast256MB_StreamsRealBytesAndZeroFillsTheSparseGap()
    {
        const int bytesPerSector = 512;
        const int bytesPerCluster = 4096;
        const int recordSize = 1024;
        const long mftLcn = 2;
        const long sparseClusters = 70_000; // (2 + 70,000 + 1) * 4096 = 286,732,288 bytes > 256 MiB cap
        const long totalClusters = 2 + sparseClusters + 1;
        const long actualSize = totalClusters * bytesPerCluster;

        Assert.True(actualSize > WindowsRawVolumeReader.MaxFileBytes); // the whole point of this method

        var runABytes = new byte[2 * bytesPerCluster];
        for (var i = 0; i < runABytes.Length; i++) runABytes[i] = (byte)(i % 251);
        const long runAVolumeOffset = 10L * bytesPerCluster;

        var runCBytes = new byte[bytesPerCluster];
        for (var i = 0; i < runCBytes.Length; i++) runCBytes[i] = (byte)((i * 7 + 3) % 253);
        const long runCVolumeOffset = 20L * bytesPerCluster;

        var pagefileData = BuildNonResidentDataAttribute(
            startVcn: 0, endVcn: totalClusters - 1, allocatedSize: actualSize, actualSize: actualSize, initializedSize: actualSize,
            EncodeDataRuns((2, 10), ((ulong)sparseClusters, 0), (1, 10))); // real(2)@LCN10 -> sparse(70000) -> real(1)@LCN20
        var pagefileRecord = BuildRecordShell(24, isDirectory: false,
            BuildStandardInfoAttribute(DateTime.UtcNow.ToFileTimeUtc(), DateTime.UtcNow.ToFileTimeUtc()),
            BuildFileNameAttribute("pagefile.sys", parentRecord: 5),
            pagefileData);

        // $MFT's own bootstrap record: a single-cluster, self-referential $DATA run at its own LCN,
        // covering both this record and pagefile.sys's record placed right after it.
        var mftData = BuildNonResidentDataAttribute(0, 0, bytesPerCluster, bytesPerCluster, bytesPerCluster, EncodeDataRuns((1, mftLcn)));
        var mftRecord = BuildRecordShell(0, isDirectory: false, mftData);

        var volume = new byte[runCVolumeOffset + runCBytes.Length + bytesPerCluster];
        Array.Copy(mftRecord, 0, volume, mftLcn * bytesPerCluster, mftRecord.Length);
        Array.Copy(pagefileRecord, 0, volume, mftLcn * bytesPerCluster + recordSize, pagefileRecord.Length);
        Array.Copy(runABytes, 0, volume, runAVolumeOffset, runABytes.Length);
        Array.Copy(runCBytes, 0, volume, runCVolumeOffset, runCBytes.Length);

        var geometry = new NtfsBootSector(bytesPerSector, bytesPerCluster / bytesPerSector, bytesPerCluster, mftLcn, recordSize);
        using var reader = WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry);
        var context = NewContext(HostOs.Windows);

        using var stream = reader.OpenFileStream("test", context, @"C:\pagefile.sys");

        Assert.NotNull(stream);
        Assert.Equal(actualSize, stream!.Length);

        var head = new byte[runABytes.Length];
        stream.Seek(0, SeekOrigin.Begin);
        stream.ReadExactly(head);
        Assert.Equal(runABytes, head);

        // Deep inside the ~273 MB sparse gap: zero-filled, never read off the (tiny) backing volume.
        var sparseProbe = new byte[bytesPerCluster];
        stream.Seek(2L * bytesPerCluster + 50_000L * bytesPerCluster, SeekOrigin.Begin);
        stream.ReadExactly(sparseProbe);
        Assert.All(sparseProbe, b => Assert.Equal(0, b));

        // Tail run, on the far side of the huge sparse gap — proves multi-run reassembly, not just
        // "reads the first run and stops".
        var tail = new byte[runCBytes.Length];
        stream.Seek(actualSize - runCBytes.Length, SeekOrigin.Begin);
        stream.ReadExactly(tail);
        Assert.Equal(runCBytes, tail);

        // Belt-and-suspenders: the Live-tier metadata path resolves the SAME record correctly too.
        var metadata = reader.TryResolveMetadata("test", context, @"C:\pagefile.sys");
        Assert.NotNull(metadata);
        Assert.Equal(actualSize, metadata!.Value.SizeBytes);
    }

    // ================================================================================================
    // Finding 2 regression: a broken $MFT index must degrade to UNKNOWN, never three false "present=false"
    // ================================================================================================

    private static WindowsRawVolumeReader BrokenIndexReader()
    {
        // MftLcn points at an all-zero region — no "FILE" signature, so the bootstrap parse
        // (MftDeletedCollector.ParseRecord) fails and PathIndex/EntryIndex resolve to null, exactly
        // the "$MFT parse failed after a successful open" shape finding 2 named.
        var geometry = new NtfsBootSector(512, 8, 4096, MftLcn: 2, RecordSize: 1024);
        return WindowsRawVolumeReader.ForTesting(new MemoryStream(new byte[100_000]), geometry);
    }

    [Fact]
    public void FilesCollector_MftIndexUnavailable_ReturnsEmptyRatherThanFalsePresentFalse()
    {
        using var reader = BrokenIndexReader();
        var ctx = NewContext(HostOs.Windows);

        // An explicit-drive candidate override (same seam ExportCollector's tests already use): on this
        // suite's own non-Windows test host, IsTargetHostBootVolume always answers false, so a real
        // boot-anchored candidate would never reach TryResolveMetadata at all and this regression
        // wouldn't be exercised. The override sidesteps that host limitation, not the collector's logic.
        var facts = PageHibernationFilesCollector.Collect(
            "windows.artifacts", ctx, reader, CancellationToken.None, SingleExplicitDriveCandidate("pagefile.sys"));

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("$MFT index is unavailable", StringComparison.Ordinal));
    }

    [Fact]
    public void ExportCollector_MftIndexUnavailable_ReturnsEmpty()
    {
        using var reader = BrokenIndexReader();
        var ctx = NewContext(HostOs.Windows, labMode: true, recoverMemorySwapFiles: true);

        var facts = PageHibernationExportCollector.Collect("windows.artifacts.lab", ctx, reader, CancellationToken.None);

        Assert.Empty(facts);
    }

    // ================================================================================================
    // CopyWithHash — a pure function over two Streams
    // ================================================================================================

    [Fact]
    public void CopyWithHash_ProducesTheCorrectDigestByteCountAndBytes()
    {
        var payload = new byte[50_000];
        new Random(42).NextBytes(payload);
        using var source = new MemoryStream(payload);
        using var dest = new MemoryStream();

        var (byteCount, sha256Hex) = PageHibernationExportCollector.CopyWithHash(source, dest, CancellationToken.None);

        Assert.Equal(payload.LongLength, byteCount);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant(), sha256Hex);
        Assert.Equal(payload, dest.ToArray());
    }

    // ================================================================================================
    // Collector-level gates — runtime OS gate, raw-reader-null gate, Lab/opt-in double gate
    // ================================================================================================

    [Fact]
    public void FilesCollector_NonWindowsHost_ReturnsEmpty()
    {
        var facts = PageHibernationFilesCollector.Collect("windows.artifacts", NewContext(HostOs.MacOS), raw: null, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public void FilesCollector_RawReaderUnavailable_ReturnsEmptyRatherThanFabricatingAbsence()
    {
        // A null raw reader means "no route this run" (not elevated, wrong FS, etc.) — presence of
        // pagefile.sys/hiberfil.sys/swapfile.sys is UNKNOWN, not "absent", and no fact is fabricated.
        var ctx = NewContext(HostOs.Windows);

        var facts = PageHibernationFilesCollector.Collect("windows.artifacts", ctx, raw: null, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("unknown", StringComparison.Ordinal));
    }

    [Fact]
    public void ExportCollector_NonWindowsHost_ReturnsEmpty()
    {
        var facts = PageHibernationExportCollector.Collect(
            "windows.artifacts.lab", NewContext(HostOs.MacOS, labMode: true, recoverMemorySwapFiles: true), raw: null, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public void ExportCollector_LabModeOff_ReturnsEmptyAndNoExportAttempted()
    {
        var ctx = NewContext(HostOs.Windows, labMode: false, recoverMemorySwapFiles: true);

        var facts = PageHibernationExportCollector.Collect("windows.artifacts.lab", ctx, raw: null, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("Lab Mode is off", StringComparison.Ordinal));
    }

    [Fact]
    public void ExportCollector_OptInFlagOff_ReturnsEmptyEvenInLabMode()
    {
        var ctx = NewContext(HostOs.Windows, labMode: true, recoverMemorySwapFiles: false);

        var facts = PageHibernationExportCollector.Collect("windows.artifacts.lab", ctx, raw: null, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("--recover-memory-swap-files", StringComparison.Ordinal));
    }

    [Fact]
    public void ExportCollector_BothGatesOnButRawReaderUnavailable_ReturnsEmptyRatherThanFallback()
    {
        // Hard requirement: these files have NO legitimate standard-API fallback. A null raw reader
        // must degrade to empty, never attempt File.OpenRead on a locked system file.
        var ctx = NewContext(HostOs.Windows, labMode: true, recoverMemorySwapFiles: true);

        var facts = PageHibernationExportCollector.Collect("windows.artifacts.lab", ctx, raw: null, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public void Module_supports_only_windows()
    {
        Assert.Single(new WindowsArtifactsModule().SupportedOs, HostOs.Windows);
        Assert.Single(new WindowsArtifactsLabModule().SupportedOs, HostOs.Windows);
    }
}
