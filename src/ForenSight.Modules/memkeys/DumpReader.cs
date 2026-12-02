using System.Buffers;
using System.Threading.Channels;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MemKeys;

internal enum DumpFormat { Raw, Lime, AvmlCompressed }

/// <summary>One slice of the image. Bytes [0, CarryLength) were the tail of the previous slice of the same contiguous range; scanners start where that tail left off.</summary>
internal sealed class DumpSegment
{
    public byte[] Buffer = Array.Empty<byte>();
    public int Length;
    public int CarryLength;
    public int OpenRunLength;       // trailing printable bytes of the carry that were an unfinished text run
    public long BaseAddress;        // physical address of Buffer[0]
    public bool Final;              // last slice of its contiguous range: unfinished runs are complete
}

/// <summary>Streams a memory image (raw, LiME, AVML compressed) once, in overlapping chunks, to a parallel consumer.</summary>
internal static class DumpReader
{
    public const int Carry = 4096;
    public const int ChunkSize = 64 * 1024 * 1024;

    public static DumpFormat Detect(string path)
    {
        using var fs = ReadOnlyOpen.Open(path);
        var h = new byte[4];
        if (fs.Read(h, 0, 4) < 4) return DumpFormat.Raw;
        if (h[0] == 0x45 && h[1] == 0x4D && h[2] == 0x69 && h[3] == 0x4C) return DumpFormat.Lime;
        if (h[0] == 'A' && h[1] == 'V' && h[2] == 'M' && h[3] == 'L') return DumpFormat.AvmlCompressed;
        return DumpFormat.Raw;
    }

    /// <summary>Reads the image sequentially and feeds <paramref name="consume"/> from <paramref name="workers"/> threads. Returns the image bytes read and the notes on anything unreadable.</summary>
    public static async Task<(long BytesRead, string? Problem)> RunAsync(string path, DumpFormat format, int workers, Action<DumpSegment> consume, CancellationToken ct, int chunkSize = ChunkSize)
    {
        var channel = Channel.CreateBounded<DumpSegment>(Math.Max(1, workers));
        var consumers = Enumerable.Range(0, Math.Max(1, workers)).Select(_ => Task.Run(async () =>
        {
            await foreach (var seg in channel.Reader.ReadAllAsync(ct))
            {
                try { consume(seg); }
                finally { ArrayPool<byte>.Shared.Return(seg.Buffer); }
            }
        }, ct)).ToArray();

        long total = 0;
        string? problem = null;
        try
        {
            await Task.Run(async () =>
            {
                using var fs = ReadOnlyOpen.Open(path);
                var feeder = new Feeder(channel.Writer, chunkSize, ct);
                if (format == DumpFormat.Raw)
                {
                    await feeder.RawRangeAsync(fs, 0, fs.Length);
                    total = fs.Length;
                }
                else problem = await feeder.LimeAsync(fs, format == DumpFormat.AvmlCompressed);
                if (format != DumpFormat.Raw) total = feeder.BytesFed;
            }, ct);
        }
        finally { channel.Writer.TryComplete(); }
        await Task.WhenAll(consumers);
        return (total, problem);
    }

    private sealed class Feeder
    {
        private readonly ChannelWriter<DumpSegment> _w;
        private readonly int _chunk;
        private readonly CancellationToken _ct;
        private byte[] _tail = Array.Empty<byte>();
        private int _openRun;
        private long _nextAddress = -1;
        public long BytesFed;

        public Feeder(ChannelWriter<DumpSegment> w, int chunk, CancellationToken ct) { _w = w; _chunk = chunk; _ct = ct; }

        // Reads `length` bytes of a raw run starting at the stream's current position and physical address `address`.
        public async Task RawRangeAsync(Stream s, long address, long length)
        {
            s.Position = 0;
            long left = length;
            while (left > 0)
            {
                var take = (int)Math.Min(_chunk, left);
                var seg = NewSegment(address, take);
                var got = 0;
                while (got < take)
                {
                    var n = await s.ReadAsync(seg.Buffer.AsMemory(seg.CarryLength + got, take - got), _ct);
                    if (n <= 0) break;
                    got += n;
                }
                seg.Length = seg.CarryLength + got;
                left -= take;
                address += take;
                seg.Final = left <= 0 || got < take;
                await Emit(seg, address);
                if (got < take) break;
            }
        }

        public async Task<string?> LimeAsync(Stream s, bool compressed)
        {
            var hdr = new byte[32];
            while (true)
            {
                var n = 0;
                while (n < 32) { var r = s.Read(hdr, n, 32 - n); if (r <= 0) break; n += r; }
                if (n == 0) return null;
                if (n < 32) return "the image ends inside a range header";
                var magic = BitConverter.ToUInt32(hdr, 0);
                if (magic != 0x4C694D45 && magic != 0x4C4D5641) return "a range header has an unknown signature, so the rest of the image was not read";
                var start = BitConverter.ToInt64(hdr, 8);
                var end = BitConverter.ToInt64(hdr, 16);
                if (end < start || end - start > (1L << 40) || (compressed && end - start >= (256L << 20))) return "a range header holds an impossible address range";
                var len = end - start + 1;
                if (compressed)
                {
                    var whole = new byte[len];
                    if (!Snappy.ReadFramed(s, whole, 0, len)) return "a compressed block could not be decoded, so the rest of the image was not read";
                    var trailer = new byte[8];
                    if (s.Read(trailer, 0, 8) < 8) return "a compressed block has no trailer";
                    await FeedBuffer(whole, start);
                }
                else await FeedStream(s, start, len);
                BytesFed += len;
            }
        }

        private async Task FeedBuffer(byte[] data, long address)
        {
            using var ms = new MemoryStream(data, false);
            await FeedStream(ms, address, data.Length);
        }

        private async Task FeedStream(Stream s, long address, long length)
        {
            long left = length;
            while (left > 0)
            {
                var take = (int)Math.Min(_chunk, left);
                var seg = NewSegment(address, take);
                var got = 0;
                while (got < take)
                {
                    var n = await s.ReadAsync(seg.Buffer.AsMemory(seg.CarryLength + got, take - got), _ct);
                    if (n <= 0) break;
                    got += n;
                }
                seg.Length = seg.CarryLength + got;
                left -= take;
                address += take;
                seg.Final = left <= 0 || got < take;
                await Emit(seg, address);
                if (got < take) return;
            }
        }

        // Allocates a pooled buffer holding the carried tail (only when this slice continues the previous one) followed by room for `take` bytes.
        private DumpSegment NewSegment(long address, int take)
        {
            var contiguous = address == _nextAddress && _tail.Length > 0;
            var carry = contiguous ? _tail.Length : 0;
            var buf = ArrayPool<byte>.Shared.Rent(carry + take);
            if (contiguous) _tail.CopyTo(buf, 0);
            return new DumpSegment { Buffer = buf, CarryLength = carry, OpenRunLength = contiguous ? _openRun : 0, BaseAddress = address - carry };
        }

        private async Task Emit(DumpSegment seg, long nextAddress)
        {
            var keep = Math.Min(Carry, seg.Length);
            _tail = seg.Buffer.AsSpan(seg.Length - keep, keep).ToArray();
            _nextAddress = seg.Final ? -1 : nextAddress;
            var open = 0;
            while (open < keep && TextRuns.IsText(_tail[keep - 1 - open])) open++;
            _openRun = open;
            await _w.WriteAsync(seg, _ct);
        }
    }
}

internal static class TextRuns
{
    public static bool IsText(byte b) => (b >= 0x20 && b <= 0x7E) || b == 9 || b == 10 || b == 13;
}
