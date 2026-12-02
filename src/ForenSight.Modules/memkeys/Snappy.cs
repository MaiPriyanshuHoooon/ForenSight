namespace ForenSight.Modules.MemKeys;

/// <summary>Snappy block and frame-stream decoder (AVML compressed images), first-party so no dependency is added.</summary>
internal static class Snappy
{
    /// <summary>Decodes one raw snappy block into <paramref name="dst"/>; returns bytes written, or -1 when the block is malformed.</summary>
    public static int DecodeBlock(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        var i = 0;
        uint want = 0;
        for (var shift = 0; ; shift += 7)
        {
            if (i >= src.Length || shift > 28) return -1;
            var b = src[i++];
            want |= (uint)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
        }
        if (want > dst.Length) return -1;
        var o = 0;
        while (i < src.Length)
        {
            var tag = src[i++];
            int len, off;
            switch (tag & 3)
            {
                case 0:
                    len = tag >> 2;
                    if (len >= 60)
                    {
                        var extra = len - 59;
                        if (i + extra > src.Length) return -1;
                        len = 0;
                        for (var k = 0; k < extra; k++) len |= src[i + k] << (8 * k);
                        i += extra;
                    }
                    len++;
                    if (i + len > src.Length || o + len > want) return -1;
                    src.Slice(i, len).CopyTo(dst[o..]);
                    i += len; o += len;
                    continue;
                case 1:
                    if (i >= src.Length) return -1;
                    len = 4 + ((tag >> 2) & 7);
                    off = ((tag >> 5) << 8) | src[i++];
                    break;
                case 2:
                    if (i + 2 > src.Length) return -1;
                    len = 1 + (tag >> 2);
                    off = src[i] | (src[i + 1] << 8);
                    i += 2;
                    break;
                default:
                    if (i + 4 > src.Length) return -1;
                    len = 1 + (tag >> 2);
                    off = src[i] | (src[i + 1] << 8) | (src[i + 2] << 16) | (src[i + 3] << 24);
                    i += 4;
                    break;
            }
            if (off <= 0 || off > o || o + len > want) return -1;
            for (var k = 0; k < len; k++, o++) dst[o] = dst[o - off];   // overlapping copy is the format's run-length case
        }
        return o == want ? o : -1;
    }

    /// <summary>Reads framed snappy chunks from <paramref name="s"/> until exactly <paramref name="want"/> bytes are produced; false on a malformed or short stream.</summary>
    public static bool ReadFramed(Stream s, byte[] dst, int dstOffset, long want)
    {
        var produced = 0L;
        var hdr = new byte[4];
        var block = new byte[65536 + 4 + 64];
        var plain = new byte[65536];
        while (produced < want)
        {
            if (!Fill(s, hdr, 4)) return false;
            var type = hdr[0];
            var len = hdr[1] | (hdr[2] << 8) | (hdr[3] << 16);
            if (len > block.Length) return false;
            if (!Fill(s, block, len)) return false;
            if (type == 0xFF || type == 0xFE || (type >= 0x80 && type <= 0xFD)) continue;
            if (type > 0x01 || len < 4) return false;
            int n;
            if (type == 0x01) { n = len - 4; Array.Copy(block, 4, plain, 0, n); }
            else { n = DecodeBlock(block.AsSpan(4, len - 4), plain); if (n < 0) return false; }   // the masked CRC is not checked: the image's own SHA-256 is the integrity record
            if (produced + n > want) return false;
            Array.Copy(plain, 0, dst, dstOffset + produced, n);
            produced += n;
        }
        return true;
    }

    private static bool Fill(Stream s, byte[] buf, int count)
    {
        var got = 0;
        while (got < count)
        {
            var n = s.Read(buf, got, count - got);
            if (n <= 0) return false;
            got += n;
        }
        return true;
    }
}
