using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

// W3 (docs/PRIORITY-BUILD.md, amend Gateway #15): UserAssist ROT13 decode and the new
// ShellItemParser (hand-rolled, pure — no I/O), against synthetic/crafted byte arrays. Never real
// case data. Mirrors WindowsArtifactsPhase1bTests's style for the other hand-rolled parsers.
public sealed class WindowsArtifactsW3Tests
{
    // ---- UserAssistCollector.Rot13 ------------------------------------------------------------

    [Theory]
    [InlineData("Uryyb", "Hello")]
    [InlineData("N2PNPUVRQ.rkr", "A2CACHIED.exe")] // digits/punctuation untouched, only letters rotate
    public void Rot13_decodes_letters_only_leaving_digits_and_punctuation_untouched(string encoded, string expected) =>
        Assert.Equal(expected, UserAssistCollector.Rot13(encoded));

    [Fact]
    public void Rot13_is_its_own_inverse() =>
        Assert.Equal("Hello", UserAssistCollector.Rot13(UserAssistCollector.Rot13("Hello")));

    // ---- ShellItemParser -----------------------------------------------------------------------

    [Fact]
    public void Fails_closed_on_a_buffer_shorter_than_the_minimum_header()
    {
        var parsed = ShellItemParser.Parse(new byte[] { 0x01, 0x00 });
        Assert.NotNull(parsed.Note);
        Assert.Null(parsed.Name);
    }

    [Fact]
    public void Unhandled_item_type_is_disclosed_never_guessed()
    {
        var item = new byte[] { 0x04, 0x00, 0x99, 0x00 };
        var parsed = ShellItemParser.Parse(item);
        Assert.Equal((byte)0x99, parsed.ItemTypeRaw);
        Assert.Null(parsed.Name);
        Assert.Contains("unhandled", parsed.Note);
    }

    [Fact]
    public void Root_folder_item_maps_a_known_clsid_to_its_friendly_name()
    {
        var guid = new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D"); // the This PC / My Computer CLSID
        using var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms))
        {
            w.Write((ushort)20);
            w.Write((byte)0x1F);
            w.Write((byte)0x50); // sort index
            w.Write(guid.ToByteArray());
        }

        var parsed = ShellItemParser.Parse(ms.ToArray());
        Assert.Equal("This PC", parsed.Name);
    }

    [Fact]
    public void Root_folder_item_with_unknown_clsid_passes_the_guid_through_verbatim()
    {
        var guid = Guid.NewGuid();
        using var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms))
        {
            w.Write((ushort)20);
            w.Write((byte)0x1F);
            w.Write((byte)0x00);
            w.Write(guid.ToByteArray());
        }

        var parsed = ShellItemParser.Parse(ms.ToArray());
        Assert.Equal($"{{{guid.ToString().ToUpperInvariant()}}}", parsed.Name);
    }

    [Fact]
    public void Volume_item_decodes_the_drive_letter_string()
    {
        var driveBytes = Encoding.ASCII.GetBytes(@"C:\" + "\0");
        using var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms))
        {
            w.Write((ushort)(3 + driveBytes.Length));
            w.Write((byte)0x2F);
            ms.Write(driveBytes);
        }

        var parsed = ShellItemParser.Parse(ms.ToArray());
        Assert.Equal(@"C:\", parsed.Name);
    }

    // Field order below is the layout VERIFIED byte-for-byte against a real v9 block on the Windows
    // host (C:\Users -> MFT entry 3398, long name at block-relative +0x2E); v7/v8 differ only by the
    // two version-gated 4-byte unknowns. An earlier builder here omitted the +0x12 unknown and the
    // long-string-size field, which silently shifted the MFT reference and the long name.
    private static byte[] BuildFileEntryWithBeef0004(
        string shortName, string longName, ushort createdDate, ushort createdTime,
        ushort accessedDate, ushort accessedTime, ushort mftEntry, ushort mftSeq, ushort version = 9)
    {
        var shortNameBytes = Encoding.ASCII.GetBytes(shortName + "\0");
        var longNameBytes = Encoding.Unicode.GetBytes(longName + "\0");

        using var block = new MemoryStream();
        using (var bw = new BinaryWriter(block))
        {
            var fixedLen = 38 + (version >= 9 ? 4 : 0) + (version >= 8 ? 4 : 0);
            bw.Write((ushort)(fixedLen + longNameBytes.Length + 2)); // block size incl. trailing offset
            bw.Write(version);                                       // >=7 => file reference present
            bw.Write(new byte[] { 0x04, 0x00, 0xEF, 0xBE });         // BEEF0004 signature
            bw.Write(createdDate);                                   // +0x08
            bw.Write(createdTime);
            bw.Write(accessedDate);                                  // +0x0C
            bw.Write(accessedTime);
            bw.Write((ushort)0x2E);                                  // +0x10 identifier
            bw.Write((ushort)0);                                     // +0x12 unknown
            bw.Write(((ulong)mftSeq << 48) | mftEntry);              // +0x14 MFT file reference
            bw.Write(0UL);                                           // +0x1C unknown
            bw.Write((ushort)0);                                     // +0x24 long string size
            if (version >= 9) bw.Write(0u);                          // +0x26 unknown
            if (version >= 8) bw.Write(0u);                          // +0x2A unknown
            bw.Write(longNameBytes);                                 // +0x2E long name
            bw.Write((ushort)0);                                     // first-extension-block offset
        }
        var blockBytes = block.ToArray();

        using var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms))
        {
            var totalSize = 14 + shortNameBytes.Length + blockBytes.Length;
            w.Write((ushort)totalSize);
            w.Write((byte)0x31); // directory, ANSI primary name
            w.Write((byte)0);    // unknown/flags
            w.Write(0u);         // file size (0 for a directory)
            w.Write((ushort)0);  // primary DOS last-modified date (unused by this test)
            w.Write((ushort)0);  // primary DOS last-modified time
            w.Write((ushort)0);  // attributes
            w.Write(shortNameBytes);
            w.Write(blockBytes);
        }
        return ms.ToArray();
    }

    [Fact]
    public void FileEntry_with_beef0004_extension_decodes_long_name_and_mft_reference()
    {
        var bytes = BuildFileEntryWithBeef0004(
            "PROGRA~1", "Program Files", createdDate: 22735, createdTime: 21450,
            accessedDate: 22735, accessedTime: 21450, mftEntry: 12345, mftSeq: 7);

        var parsed = ShellItemParser.Parse(bytes);

        Assert.Equal((byte)0x31, parsed.ItemTypeRaw);
        Assert.Equal("Program Files", parsed.LongName);
        Assert.Equal(12345, parsed.MftEntryNumber);
        Assert.Equal(7, parsed.MftSequenceNumber);
        Assert.NotNull(parsed.CreatedUtc);
        Assert.NotNull(parsed.AccessedUtc);
        Assert.Contains("BEEF0004", parsed.Note);
    }

    [Fact]
    public void FileEntry_without_a_beef0004_block_still_yields_the_short_name_and_no_throw()
    {
        var shortNameBytes = Encoding.ASCII.GetBytes("DOCS\0");
        using var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms))
        {
            w.Write((ushort)(14 + shortNameBytes.Length));
            w.Write((byte)0x31);
            w.Write((byte)0);
            w.Write(0u);
            w.Write((ushort)0);
            w.Write((ushort)0);
            w.Write((ushort)0);
            w.Write(shortNameBytes);
        }

        var parsed = ShellItemParser.Parse(ms.ToArray());
        Assert.Equal("DOCS", parsed.Name);
        Assert.Null(parsed.LongName);
        Assert.Null(parsed.MftEntryNumber);
    }

    [Fact]
    public void Hostile_declared_block_size_never_throws_and_degrades_cleanly()
    {
        // A BEEF0004 block whose own declared size claims far more than the buffer actually has —
        // must clamp to the item's own bound, never read past it or throw.
        var bytes = BuildFileEntryWithBeef0004("X", "Y", 0, 0, 0, 0, 1, 1);
        bytes[14] = 0xFF; // corrupt the block-size field's low byte to something huge
        bytes[15] = 0x7F;

        var parsed = ShellItemParser.Parse(bytes); // must not throw
        Assert.Equal((byte)0x31, parsed.ItemTypeRaw);
    }

    // ---- ShellBagsCollector / UserAssistCollector / BamCollector runtime OS gate --------------

    private static CollectionContext NonWindowsContext() => new()
    {
        TargetPath = "/",
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOs.MacOS,
    };

    [Fact]
    public void ShellBagsCollector_returns_empty_cleanly_on_a_non_windows_host() =>
        Assert.Empty(ShellBagsCollector.Collect("windows.artifacts", NonWindowsContext(), raw: null, CancellationToken.None));

    [Fact]
    public void UserAssistCollector_returns_empty_cleanly_on_a_non_windows_host() =>
        Assert.Empty(UserAssistCollector.Collect("windows.artifacts", NonWindowsContext(), raw: null, CancellationToken.None));

    [Fact]
    public void BamCollector_returns_empty_cleanly_on_a_non_windows_host() =>
        Assert.Empty(BamCollector.Collect("windows.artifacts", NonWindowsContext(), raw: null, CancellationToken.None));
}
