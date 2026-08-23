using System.Text;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// BinaryPlist is a from-scratch bplist00 reader (Safari Downloads/Bookmarks/TopSites.plist).
/// Hand-builds a small, deterministic bplist00 file byte-for-byte (rather than shelling out to
/// macOS's `plutil` — keeps the test portable and independent of the parser's own correctness)
/// and asserts every object type the Safari collector actually relies on: dict, ASCII string,
/// int, array, and date.
/// </summary>
public sealed class BinaryPlistTests
{
    /// <summary>Minimal bplist00 encoder — test-only, supports exactly the object shapes this
    /// suite needs (object ref size and offset int size both fixed at 1 byte, fine for the tiny
    /// fixtures here).</summary>
    private sealed class Builder
    {
        private readonly List<byte[]> _objects = new();

        public int AddString(string s)
        {
            var bytes = Encoding.ASCII.GetBytes(s);
            var obj = new byte[1 + bytes.Length];
            obj[0] = (byte)(0x50 | bytes.Length); // type 0x5 (ASCII string), length in low nibble
            Array.Copy(bytes, 0, obj, 1, bytes.Length);
            _objects.Add(obj);
            return _objects.Count - 1;
        }

        public int AddInt(long value)
        {
            var obj = new byte[] { 0x10, (byte)value }; // type 0x1, size-code 0 = 1 byte
            _objects.Add(obj);
            return _objects.Count - 1;
        }

        public int AddDate(double secondsSince2001)
        {
            var bytes = BitConverter.GetBytes(secondsSince2001);
            Array.Reverse(bytes); // big-endian
            var obj = new byte[9];
            obj[0] = 0x33;
            Array.Copy(bytes, 0, obj, 1, 8);
            _objects.Add(obj);
            return _objects.Count - 1;
        }

        public int AddArray(params int[] refs)
        {
            var obj = new byte[1 + refs.Length];
            obj[0] = (byte)(0xA0 | refs.Length);
            for (var i = 0; i < refs.Length; i++)
                obj[1 + i] = (byte)refs[i];
            _objects.Add(obj);
            return _objects.Count - 1;
        }

        public int AddDict(params (int Key, int Value)[] pairs)
        {
            var obj = new byte[1 + pairs.Length * 2];
            obj[0] = (byte)(0xD0 | pairs.Length);
            for (var i = 0; i < pairs.Length; i++)
                obj[1 + i] = (byte)pairs[i].Key;
            for (var i = 0; i < pairs.Length; i++)
                obj[1 + pairs.Length + i] = (byte)pairs[i].Value;
            _objects.Add(obj);
            return _objects.Count - 1;
        }

        public byte[] Build(int topObjectIndex)
        {
            var buffer = new List<byte>();
            buffer.AddRange("bplist00"u8.ToArray());

            var offsets = new List<int>();
            foreach (var obj in _objects)
            {
                offsets.Add(buffer.Count);
                buffer.AddRange(obj);
            }

            var offsetTableOffset = buffer.Count;
            foreach (var off in offsets)
                buffer.Add((byte)off);

            buffer.AddRange(new byte[6]); // unused
            buffer.Add(1); // offsetIntSize
            buffer.Add(1); // objectRefSize
            buffer.AddRange(BigEndian8((ulong)_objects.Count));
            buffer.AddRange(BigEndian8((ulong)topObjectIndex));
            buffer.AddRange(BigEndian8((ulong)offsetTableOffset));
            return buffer.ToArray();
        }

        private static byte[] BigEndian8(ulong value)
        {
            var bytes = new byte[8];
            for (var i = 7; i >= 0; i--)
            {
                bytes[i] = (byte)(value & 0xFF);
                value >>= 8;
            }
            return bytes;
        }
    }

    [Fact]
    public void Parses_dict_string_int_array_and_date()
    {
        var b = new Builder();
        var keyName = b.AddString("Title");
        var valName = b.AddString("ForenSight");
        var keyCount = b.AddString("VisitCount");
        var valCount = b.AddInt(3);
        var keyTags = b.AddString("Tags");
        var tag1 = b.AddString("evidence");
        var tag2 = b.AddString("triage");
        var tagsArray = b.AddArray(tag1, tag2);
        var keyDate = b.AddString("Added");
        var valDate = b.AddDate(0); // exactly the Apple epoch, 2001-01-01T00:00:00Z
        var root = b.AddDict((keyName, valName), (keyCount, valCount), (keyTags, tagsArray), (keyDate, valDate));

        var bytes = b.Build(root);
        var parsed = BinaryPlist.Parse(bytes);

        var dict = Assert.IsType<Dictionary<string, object?>>(parsed);
        Assert.Equal("ForenSight", dict["Title"]);
        Assert.Equal(3L, dict["VisitCount"]);
        var tags = Assert.IsType<List<object?>>(dict["Tags"]);
        Assert.Equal(new object?[] { "evidence", "triage" }, tags);
        var added = Assert.IsType<DateTimeOffset>(dict["Added"]);
        Assert.Equal(new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero), added);
    }

    [Fact]
    public void One_byte_ints_above_127_decode_unsigned_not_negative()
    {
        // CFBinaryPlist 1-byte ints are unsigned (0-255). Reading them signed turned Wi-Fi 5GHz
        // channels 149/153/157 into -107/-103/-99. Each value 128..255 must round-trip positive.
        var b = new Builder();
        var k149 = b.AddString("c149");
        var v149 = b.AddInt(149);
        var k157 = b.AddString("c157");
        var v157 = b.AddInt(157);
        var k255 = b.AddString("max");
        var v255 = b.AddInt(255);
        var k127 = b.AddString("c127");           // boundary that was always fine
        var v127 = b.AddInt(127);
        var root = b.AddDict((k149, v149), (k157, v157), (k255, v255), (k127, v127));

        var dict = Assert.IsType<Dictionary<string, object?>>(BinaryPlist.Parse(b.Build(root)));

        Assert.Equal(149L, dict["c149"]);
        Assert.Equal(157L, dict["c157"]);
        Assert.Equal(255L, dict["max"]);
        Assert.Equal(127L, dict["c127"]);
    }

    [Fact]
    public void Rejects_bad_magic_without_throwing_an_unrelated_exception_type()
    {
        var bad = Encoding.ASCII.GetBytes("not-a-bplist-file-at-all-000000000000000000");
        Assert.Throws<InvalidDataException>(() => BinaryPlist.Parse(bad));
    }

    [Fact]
    public void Rejects_a_truncated_file_without_reading_out_of_bounds()
    {
        var b = new Builder();
        var k = b.AddString("k");
        var v = b.AddString("v");
        var root = b.AddDict((k, v));
        var full = b.Build(root);

        // Untrusted-input defense (§0.2): truncating past the header must throw a contained
        // exception, never an unhandled IndexOutOfRangeException.
        var truncated = full[..(full.Length - 10)];
        var ex = Record.Exception(() => BinaryPlist.Parse(truncated));
        Assert.IsType<InvalidDataException>(ex);
    }

    [Fact]
    public async Task Rejects_a_wide_self_referencing_graph_fast_instead_of_hanging()
    {
        // Code-review B2: MaxDepth alone bounds recursion DEPTH, not FAN-OUT. A narrow-but-deep
        // chain where every level's array re-references the SAME single next object multiplies
        // out to fanOut^levels total ReadObject calls with NO exception ever firing (depth never
        // exceeds MaxDepth=64, so that guard never trips) — an effectively-infinite hang from a
        // ~250-byte hostile file. 60 levels x 3-wide fan-out = 3^60 (~4.2e28) calls if unbounded;
        // the whole-parse visit budget must catch this well before that, in low-thousands of
        // ReadObject calls (61 objects x 64), so this finishes in milliseconds, not never.
        var b = new Builder();
        const int levels = 60;
        const int fanOut = 3;
        var next = b.AddString("leaf");
        for (var level = 0; level < levels; level++)
            next = b.AddArray(Enumerable.Repeat(next, fanOut).ToArray());
        var bytes = b.Build(next);

        var task = Task.Run(() => BinaryPlist.Parse(bytes));
        var winner = await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(5)));

        Assert.True(ReferenceEquals(winner, task),
            "BinaryPlist.Parse did not return within 5s — the fan-out work-budget guard regressed " +
            "and this hostile fixture is hanging again.");
        var ex = await Record.ExceptionAsync(() => task);
        Assert.IsType<InvalidDataException>(ex);
        Assert.Contains("visit budget", ex!.Message);
    }
}
