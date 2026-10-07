using System.Buffers.Binary;
using System.Text;
using Registry;

namespace ForenSight.Tests.Functional;

/// <summary>Minimal regf writer for synthetic fixtures: nested keys, REG_SZ/BINARY/DWORD/QWORD values, LastWrite stamps.</summary>
internal sealed class SyntheticKey
{
    public string Name { get; }
    public DateTime LastWriteUtc { get; set; } = new(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    public List<SyntheticKey> Children { get; } = [];
    public List<(string Name, uint Type, byte[] Data)> Values { get; } = [];
    public SyntheticKey(string name) => Name = name;

    public SyntheticKey Key(string path)
    {
        var cur = this;
        foreach (var part in path.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            var next = cur.Children.FirstOrDefault(c => c.Name.Equals(part, StringComparison.OrdinalIgnoreCase));
            if (next is null) { next = new SyntheticKey(part); cur.Children.Add(next); }
            cur = next;
        }
        return cur;
    }

    public SyntheticKey Str(string name, string value) { Values.Add((name, 1, Encoding.Unicode.GetBytes(value + "\0"))); return this; }
    public SyntheticKey Dword(string name, uint value) { Values.Add((name, 4, BitConverter.GetBytes(value))); return this; }
    public SyntheticKey Bin(string name, byte[] value) { Values.Add((name, 3, value)); return this; }
    public SyntheticKey FileTime(string name, DateTime utc) { Values.Add((name, 11, BitConverter.GetBytes(utc.ToFileTimeUtc()))); return this; }
    public SyntheticKey Multi(string name, params string[] values) { Values.Add((name, 7, Encoding.Unicode.GetBytes(string.Join("\0", values) + "\0\0"))); return this; }
}

internal static class SyntheticHive
{
    public static RegistryHive Build(SyntheticKey root, string path = "SYNTH")
    {
        var hive = new RegistryHive(BuildBytes(root), path);
        if (!hive.ParseHive())
            throw new InvalidOperationException("synthetic hive did not parse");
        return hive;
    }

    public static byte[] BuildBytes(SyntheticKey root)
    {
        var cells = new MemoryStream(); // offsets are relative to the first hbin (0x1000 in the file)
        cells.Write(new byte[32]); // hbin header placeholder, patched below
        int Alloc(byte[] data)
        {
            var size = (data.Length + 4 + 7) & ~7;
            var off = (int)cells.Position;
            var b = new byte[size];
            BinaryPrimitives.WriteInt32LittleEndian(b, -size);
            data.CopyTo(b, 4);
            cells.Write(b);
            return off;
        }

        int WriteKey(SyntheticKey k, int parent, bool isRoot)
        {
            var childOffsets = new List<int>();
            var nkIndex = Alloc(new byte[0x50 + Encoding.ASCII.GetByteCount(k.Name)]); // reserve; patched below
            foreach (var c in k.Children)
                childOffsets.Add(WriteKey(c, nkIndex, false));

            var valueOffsets = new List<int>();
            foreach (var (name, type, data) in k.Values)
            {
                int dataLen = data.Length, dataOff;
                if (data.Length <= 4)
                {
                    dataOff = BitConverter.ToInt32(data.Concat(new byte[4]).Take(4).ToArray());
                    dataLen |= unchecked((int)0x80000000);
                }
                else dataOff = Alloc(data);
                var nameBytes = Encoding.ASCII.GetBytes(name);
                var vk = new byte[0x14 + nameBytes.Length];
                vk[0] = (byte)'v'; vk[1] = (byte)'k';
                BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(2), (ushort)nameBytes.Length);
                BinaryPrimitives.WriteInt32LittleEndian(vk.AsSpan(4), dataLen);
                BinaryPrimitives.WriteInt32LittleEndian(vk.AsSpan(8), dataOff);
                BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(12), type);
                BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(16), (ushort)(nameBytes.Length > 0 ? 1 : 0));
                nameBytes.CopyTo(vk, 0x14);
                valueOffsets.Add(Alloc(vk));
            }
            var vlist = -1;
            if (valueOffsets.Count > 0)
            {
                var vl = new byte[valueOffsets.Count * 4];
                for (var i = 0; i < valueOffsets.Count; i++) BinaryPrimitives.WriteInt32LittleEndian(vl.AsSpan(i * 4), valueOffsets[i]);
                vlist = Alloc(vl);
            }
            var slist = -1;
            if (childOffsets.Count > 0)
            {
                var order = Enumerable.Range(0, childOffsets.Count).OrderBy(i => k.Children[i].Name, StringComparer.OrdinalIgnoreCase).ToList();
                var lf = new byte[4 + childOffsets.Count * 8];
                lf[0] = (byte)'l'; lf[1] = (byte)'f';
                BinaryPrimitives.WriteUInt16LittleEndian(lf.AsSpan(2), (ushort)childOffsets.Count);
                for (var i = 0; i < order.Count; i++)
                {
                    BinaryPrimitives.WriteInt32LittleEndian(lf.AsSpan(4 + i * 8), childOffsets[order[i]]);
                    var nm = Encoding.ASCII.GetBytes(k.Children[order[i]].Name + "\0\0\0\0");
                    nm.AsSpan(0, 4).CopyTo(lf.AsSpan(8 + i * 8));
                }
                slist = Alloc(lf);
            }

            var nameB = Encoding.ASCII.GetBytes(k.Name);
            var nk = new byte[0x4C + nameB.Length];
            nk[0] = (byte)'n'; nk[1] = (byte)'k';
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(2), (ushort)(0x20 | (isRoot ? 0x0C : 0)));
            BinaryPrimitives.WriteInt64LittleEndian(nk.AsSpan(4), k.LastWriteUtc.ToFileTimeUtc());
            BinaryPrimitives.WriteInt32LittleEndian(nk.AsSpan(0x10), parent);
            BinaryPrimitives.WriteInt32LittleEndian(nk.AsSpan(0x14), childOffsets.Count);
            BinaryPrimitives.WriteInt32LittleEndian(nk.AsSpan(0x1C), slist);
            BinaryPrimitives.WriteInt32LittleEndian(nk.AsSpan(0x20), -1);
            BinaryPrimitives.WriteInt32LittleEndian(nk.AsSpan(0x24), k.Values.Count);
            BinaryPrimitives.WriteInt32LittleEndian(nk.AsSpan(0x28), vlist);
            BinaryPrimitives.WriteInt32LittleEndian(nk.AsSpan(0x2C), -1);
            BinaryPrimitives.WriteInt32LittleEndian(nk.AsSpan(0x30), -1);
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x48), (ushort)nameB.Length);
            nameB.CopyTo(nk, 0x4C);
            // Rewrite the reserved cell in place now every offset is known.
            var saved = cells.Position;
            cells.Position = nkIndex + 4;
            cells.Write(nk);
            cells.Position = saved;
            return nkIndex;
        }

        var rootOff = WriteKey(root, -1, true);
        var total = (int)cells.Length;
        var hbinSize = (total + 0xFFF) & ~0xFFF;
        var body = new byte[hbinSize];
        cells.ToArray().CopyTo(body, 0);
        Encoding.ASCII.GetBytes("hbin").CopyTo(body, 0);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(8), hbinSize);
        // One free cell fills the tail so the hbin walk stays well-formed.
        if (hbinSize > total) BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(total), hbinSize - total);

        var file = new byte[0x1000 + hbinSize];
        Encoding.ASCII.GetBytes("regf").CopyTo(file, 0);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(4), 1);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(8), 1);
        BinaryPrimitives.WriteInt64LittleEndian(file.AsSpan(0xC), DateTime.UtcNow.ToFileTimeUtc());
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x14), 1);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x18), 3);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x1C), 0);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x20), 1);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x24), rootOff);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x28), hbinSize);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x2C), 1);
        uint x = 0;
        for (var i = 0; i < 0x1FC; i += 4) x ^= BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(i));
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x1FC), x);
        body.CopyTo(file, 0x1000);
        return file;
    }
}
