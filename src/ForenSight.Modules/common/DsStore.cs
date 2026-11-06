using System.Buffers.Binary;
using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>
/// Read-only parser for Finder's <c>.DS_Store</c> ("Bud1" buddy-allocator B-tree). Walks only the live
/// DSDB tree, so stale records in freed blocks are never reported. Untrusted input: every offset is
/// bounds-checked and a malformed file yields whatever was parsed before the fault, never an exception.
/// </summary>
internal static class DsStore
{
    /// <summary>Every live record whose value is a string ('ustr'), as (file name, 4-char code, value).</summary>
    public static List<(string Name, string Code, string Value)> ReadStrings(byte[] data)
    {
        var result = new List<(string, string, string)>();
        try
        {
            if (data.Length < 36 || Encoding.ASCII.GetString(data, 4, 4) != "Bud1")
                return result;
            var root = Span(data, (int)U32(data, 8) + 4, (int)U32(data, 12));
            var count = (int)U32(root, 0);
            if (count is < 0 or > 1_000_000) return result;
            var addresses = new uint[count];
            for (var i = 0; i < count; i++) addresses[i] = U32(root, 8 + 4 * i);

            // TOC follows the address table, padded to a multiple of 256 entries.
            var pos = 8 + 4 * ((count + 255) / 256 * 256);
            var tocCount = (int)U32(root, pos); pos += 4;
            uint? dsdb = null;
            for (var i = 0; i < tocCount && i < 64; i++)
            {
                int len = root[pos];
                var name = Encoding.ASCII.GetString(root.Slice(pos + 1, len));
                var value = U32(root, pos + 1 + len);
                pos += 1 + len + 4;
                if (name == "DSDB") dsdb = value;
            }
            if (dsdb is not { } id || id >= count) return result;

            var header = Block(data, addresses[id]);
            var visited = new HashSet<uint>();
            Walk(data, addresses, U32(header, 0), visited, result, 0);
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException or ArgumentException)
        {
            // Malformed or truncated: keep what was read.
        }
        return result;
    }

    private static void Walk(byte[] data, uint[] addresses, uint nodeId, HashSet<uint> visited,
        List<(string, string, string)> result, int depth)
    {
        if (depth > 32 || nodeId >= addresses.Length || !visited.Add(nodeId)) return;
        var node = Block(data, addresses[nodeId]);
        var rightChild = U32(node, 0);
        var count = (int)U32(node, 4);
        var pos = 8;
        for (var i = 0; i < count && pos < node.Length; i++)
        {
            if (rightChild != 0)
            {
                Walk(data, addresses, U32(node, pos), visited, result, depth + 1);
                pos += 4;
            }
            pos = ReadRecord(node, pos, result);
        }
        if (rightChild != 0)
            Walk(data, addresses, rightChild, visited, result, depth + 1);
    }

    private static int ReadRecord(ReadOnlySpan<byte> b, int pos, List<(string, string, string)> result)
    {
        var name = Utf16(b, pos, out pos);
        var code = Encoding.ASCII.GetString(b.Slice(pos, 4));
        var type = Encoding.ASCII.GetString(b.Slice(pos + 4, 4));
        pos += 8;
        switch (type)
        {
            case "ustr": result.Add((name, code, Utf16(b, pos, out pos))); break;
            case "long" or "shor" or "type": pos += 4; break;
            case "bool": pos += 1; break;
            case "comp" or "dutc": pos += 8; break;
            case "blob": pos += 4 + (int)U32(b, pos); break;
            default: throw new ArgumentException($"unknown .DS_Store value type '{type}'");
        }
        return pos;
    }

    private static string Utf16(ReadOnlySpan<byte> b, int pos, out int next)
    {
        var chars = (int)U32(b, pos);
        if (chars is < 0 or > 4096) throw new ArgumentException("implausible string length");
        next = pos + 4 + 2 * chars;
        return Encoding.BigEndianUnicode.GetString(b.Slice(pos + 4, 2 * chars));
    }

    // Address = offset | log2(size) in the low 5 bits; data offsets are relative to byte 4.
    private static ReadOnlySpan<byte> Block(byte[] data, uint address) =>
        Span(data, (int)(address & ~0x1Fu) + 4, 1 << (int)(address & 0x1F));

    private static ReadOnlySpan<byte> Span(byte[] data, int offset, int length) =>
        new ReadOnlySpan<byte>(data).Slice(offset, Math.Min(length, data.Length - offset));

    private static uint U32(ReadOnlySpan<byte> b, int pos) => BinaryPrimitives.ReadUInt32BigEndian(b.Slice(pos, 4));
}
