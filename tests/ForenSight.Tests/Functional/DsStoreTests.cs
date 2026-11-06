using System.Buffers.Binary;
using System.Text;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Finder's Put Back records (ptbL/ptbN) read from a synthetic Bud1 .DS_Store; malformed input never throws.</summary>
public sealed class DsStoreTests
{
    [Fact]
    public void Reads_put_back_strings_and_skips_other_value_types()
    {
        var file = Build(
            Rec("a.dmg", "Iloc", "blob", Blob(new byte[16])),
            Rec("a.dmg", "ptbL", "ustr", Ustr("Users/x/Downloads/")),
            Rec("a.dmg", "ptbN", "ustr", Ustr("a.dmg")),
            Rec("b 1.txt", "lg1S", "comp", new byte[8]),
            Rec("b 1.txt", "ptbN", "ustr", Ustr("b.txt")));

        var records = DsStore.ReadStrings(file);

        Assert.Equal(new[] { ("a.dmg", "ptbL", "Users/x/Downloads/"), ("a.dmg", "ptbN", "a.dmg"), ("b 1.txt", "ptbN", "b.txt") }, records);
        for (var cut = 0; cut < file.Length; cut += 97)
            DsStore.ReadStrings(file[..cut]); // truncated input: partial result, no exception
        Assert.Empty(DsStore.ReadStrings(Encoding.ASCII.GetBytes("not a ds_store file at all, really")));
    }

    // Layout (offsets relative to byte 4): root block @0x20, DSDB header block @0x1000, one leaf @0x2000.
    private static byte[] Build(params byte[][] records)
    {
        var data = new byte[4 + 0x3000];
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(0), 1);
        Encoding.ASCII.GetBytes("Bud1").CopyTo(data, 4);
        Put(data, 8, 0x20); Put(data, 12, 0x800); Put(data, 16, 0x20);

        var root = 4 + 0x20;
        Put(data, root, 2); Put(data, root + 8, 0x1000 | 5); Put(data, root + 12, 0x2000 | 12);
        var toc = root + 8 + 4 * 256;
        Put(data, toc, 1); data[toc + 4] = 4; Encoding.ASCII.GetBytes("DSDB").CopyTo(data, toc + 5); Put(data, toc + 9, 0);

        var header = 4 + 0x1000;
        Put(data, header, 1); Put(data, header + 8, (uint)records.Length); Put(data, header + 12, 1); Put(data, header + 16, 0x1000);

        var leaf = 4 + 0x2000;
        Put(data, leaf + 4, (uint)records.Length);
        var pos = leaf + 8;
        foreach (var r in records) { r.CopyTo(data, pos); pos += r.Length; }
        return data;
    }

    private static byte[] Rec(string name, string code, string type, byte[] value) =>
        [.. Ustr(name), .. Encoding.ASCII.GetBytes(code), .. Encoding.ASCII.GetBytes(type), .. value];

    private static byte[] Ustr(string s) => [.. U32((uint)s.Length), .. Encoding.BigEndianUnicode.GetBytes(s)];
    private static byte[] Blob(byte[] b) => [.. U32((uint)b.Length), .. b];
    private static byte[] U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }
    private static void Put(byte[] d, int at, uint v) => BinaryPrimitives.WriteUInt32BigEndian(d.AsSpan(at), v);
}
