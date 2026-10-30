using System.Text;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// A forward-only tar reader for an archive that came from a phone. System.Formats.Tar throws on this archive's PAX headers
/// (a uid of 4294967294 does not fit its Int32), so the few header fields needed are read here: ustar, PAX path/size, GNU long names.
/// </summary>
internal static class IosTarLite
{
    internal sealed class Item
    {
        public string Name = "";
        public long Size;
        public char Type;
        public Stream Data = Stream.Null;
    }

    private sealed class Limited(Stream inner, long length) : Stream
    {
        public long Remaining { get; private set; } = length;
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (Remaining <= 0) return 0;
            var n = inner.Read(buffer, offset, (int)Math.Min(count, Remaining));
            if (n == 0) throw new InvalidDataException("The archive ends inside a file.");
            Remaining -= n;
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => length - Remaining; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static int ReadFull(Stream s, byte[] buf, int count)
    {
        var got = 0;
        while (got < count)
        {
            var n = s.Read(buf, got, count - got);
            if (n == 0) break;
            got += n;
        }
        return got;
    }

    private static void Skip(Stream s, long count, CancellationToken ct)
    {
        var scratch = new byte[16384];
        while (count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var n = s.Read(scratch, 0, (int)Math.Min(scratch.Length, count));
            if (n == 0) throw new InvalidDataException("The archive ends inside a file.");
            count -= n;
        }
    }

    private static string Text(byte[] h, int off, int len)
    {
        var end = Array.IndexOf(h, (byte)0, off, len);
        return Encoding.UTF8.GetString(h, off, (end < 0 ? off + len : end) - off);
    }

    // Sum of the header bytes with the checksum field read as spaces (unsigned, or signed as old tars wrote it).
    private static bool Checksum(byte[] h)
    {
        long unsigned = 0, signed = 0;
        for (var i = 0; i < 512; i++)
        {
            var b = i is >= 148 and < 156 ? (byte)' ' : h[i];
            unsigned += b;
            signed += (sbyte)b;
        }
        long stored;
        try { stored = Number(h, 148, 8); }
        catch (InvalidDataException) { return false; }
        return stored == unsigned || stored == signed;
    }

    // Octal text, or GNU base-256 when the top bit of the first byte is set.
    internal static long Number(byte[] h, int off, int len)
    {
        if ((h[off] & 0x80) != 0)
        {
            long v = h[off] & 0x7F;
            for (var i = 1; i < len; i++)
            {
                if (v > long.MaxValue >> 8) throw new InvalidDataException("Number out of range in a tar header.");
                v = (v << 8) | h[off + i];
            }
            return v;
        }
        var s = Text(h, off, len).Trim(' ', '\0');
        if (s.Length == 0) return 0;
        try { return Convert.ToInt64(s, 8); }
        catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException) { throw new InvalidDataException("Unreadable number in a tar header."); }
    }

    /// <summary>Walks the entries; each Item's Data is valid until the next iteration (unread bytes are skipped automatically).</summary>
    public static IEnumerable<Item> Read(Stream s, CancellationToken ct = default, long maxBytes = long.MaxValue)
    {
        var h = new byte[512];
        string? longName = null;
        Dictionary<string, string>? pax = null;
        long total = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var got = ReadFull(s, h, 512);
            // No end-of-archive marker, or a cut inside a header, means a truncated archive; it is never read as complete.
            if (got == 0) throw new InvalidDataException("The archive ends without its end-of-archive marker (truncated).");
            if (got < 512) throw new InvalidDataException("The archive ends inside a header (truncated).");
            if (h.All(b => b == 0))
            {
                if (ReadFull(s, h, 512) == 512 && h.All(b => b == 0))
                    yield break;
                throw new InvalidDataException("The archive's end-of-archive marker is incomplete (truncated).");
            }
            if (Checksum(h) is false)
                throw new InvalidDataException("A tar header fails its checksum.");
            var type = (char)h[156];
            var size = Number(h, 124, 12);
            if (size < 0)
                throw new InvalidDataException("Negative size in a tar header.");
            var padding = (512 - size % 512) % 512;
            total += 512 + size + padding;
            if (total > maxBytes) throw new InvalidDataException("The archive is larger than the decompressed-size cap.");
            if (type is 'x' or 'g' or 'L' or 'K')
            {
                // Metadata records are small; anything bigger is refused rather than buffered.
                if (size > (1 << 20)) throw new InvalidDataException("Oversized tar metadata record.");
                var meta = new byte[size];
                if (ReadFull(s, meta, (int)size) != size) throw new InvalidDataException("The archive ends inside a header record.");
                Skip(s, padding, ct);
                if (type == 'x') pax = ParsePax(meta);
                else if (type == 'L') longName = Encoding.UTF8.GetString(meta).TrimEnd('\0');
                continue;
            }
            var name = longName ?? (Text(h, 257, 5) == "ustar" && Text(h, 345, 155) is { Length: > 0 } prefix ? prefix + "/" + Text(h, 0, 100) : Text(h, 0, 100));
            if (pax is not null)
            {
                if (pax.TryGetValue("path", out var p)) name = p;
                if (pax.TryGetValue("size", out var sz) && long.TryParse(sz, out var psz) && psz >= 0) { total += psz - size; size = psz; padding = (512 - size % 512) % 512; if (total > maxBytes) throw new InvalidDataException("The archive is larger than the decompressed-size cap."); }
            }
            longName = null;
            pax = null;
            var data = new Limited(s, size);
            yield return new Item { Name = name, Size = size, Type = type, Data = data };
            Skip(s, data.Remaining + padding, ct);
        }
    }

    private static Dictionary<string, string> ParsePax(byte[] meta)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        var pos = 0;
        while (pos < meta.Length)
        {
            var sp = Array.IndexOf(meta, (byte)' ', pos);
            if (sp < 0 || !int.TryParse(Encoding.ASCII.GetString(meta, pos, sp - pos), out var len) || len <= sp - pos + 1 || pos + len > meta.Length)
                break;
            var end = pos + len;
            if (meta[end - 1] == (byte)'\n') end--;
            var rec = Encoding.UTF8.GetString(meta, sp + 1, end - sp - 1);
            var eq = rec.IndexOf('=');
            if (eq > 0) map[rec[..eq]] = rec[(eq + 1)..];
            pos += len;
        }
        return map;
    }
}
