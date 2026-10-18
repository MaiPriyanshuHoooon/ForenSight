using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

public class CorrelationP2B2cTests
{
    [Fact]
    public void Prefetch_keeps_exe_path_and_a_serial_that_equals_the_LNK_form()
    {
        var names = new[] { @"\VOLUME{01dd39f14393af9d-f243a779}\WINDOWS\SYSTEM32\NTDLL.DLL", @"\VOLUME{01dd39f14393af9d-0000abcd}\USERS\RAJ\TOOLS\EVIL.EXE" };
        var (path, serial) = PrefetchCollector.ExecutableLocation(names, "EVIL.EXE");
        Assert.Equal(@"\USERS\RAJ\TOOLS\EVIL.EXE", path);
        Assert.Equal("0000ABCD", serial);
        Assert.Equal(JoinKeys.VolSerial(0xABCDu.ToString("X8")), JoinKeys.VolSerial(serial));
    }

    [Fact]
    public void Prefetch_without_a_volume_entry_for_the_exe_yields_nulls()
        => Assert.Equal((null, null), PrefetchCollector.ExecutableLocation(new[] { @"\VOLUME{01-02}\A.DLL" }, "X.EXE"));

    [Fact]
    public void Usn_row_carries_the_sequence_next_to_the_entry_number()
    {
        var op = new UsnJrnlCollector.UsnOperation(1, 2, (7UL << 48) | 12345UL, "a.txt", null, 0, 0, 0, 0, 1);
        var f = UsnJrnlCollector.ToFact("windows.artifacts.lab", op);
        Assert.Equal("12345", f.Fields["mft_entry_number"]);
        Assert.Equal("7", f.Fields["mft_sequence_number"]);
    }

    [Fact]
    public void Mft_deleted_row_carries_the_sequence()
    {
        var rec = new MftDeletedCollector.MftRecord { RecordNumber = 9, SequenceNumber = 4, FileName = "x.doc" };
        Assert.Equal("4", MftDeletedCollector.ToFact("crossplatform.deletedfiles", rec).Fields["mft_sequence_number"]);
    }

    [Fact]
    public void Prefetch_truncated_name_with_two_candidates_yields_nulls()
    {
        var header = "A_VERY_LONG_PROGRAM_NAME_X.EXE_AND_MORE.EXE"[..29];
        var names = new[] { @"\VOLUME{01-0000abcd}\A\" + header + "1.EXE", @"\VOLUME{01-0000abcd}\B\" + header + "2.EXE" };
        Assert.Equal((null, null), PrefetchCollector.ExecutableLocation(names, header));
    }

    [Theory]
    [InlineData(@"\VOLUME{01-AAAA0001;BBBB0002}\X\E.EXE")]
    [InlineData(@"\VOLUME{01-ABC}\X\E.EXE")]
    [InlineData(@"\VOLUME{01-ZZZZZZZZ}\X\E.EXE")]
    public void Prefetch_serial_must_be_exactly_eight_hex_digits(string name)
    {
        var (path, serial) = PrefetchCollector.ExecutableLocation(new[] { name }, "E.EXE");
        Assert.Equal(@"\X\E.EXE", path);
        Assert.Null(serial);
    }
}
