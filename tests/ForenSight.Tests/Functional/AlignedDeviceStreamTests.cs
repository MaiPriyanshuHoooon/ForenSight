using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// <see cref="AlignedDeviceStream"/> — deterministic regression for the real-device alignment bug the
/// gate's own end-to-end demo carve caught (2026-09-29): probing block size SMALLEST-first at offset 0
/// (trivially aligned to every power of two) cannot distinguish a device that genuinely only needs
/// 512-byte alignment from one that needs 4,096-byte alignment and merely tolerated a small read at
/// offset 0 by coincidence. On a real `hdiutil`-attached APFS container, every read whose size was a
/// clean multiple of 512 but NOT of 4,096 (or whose offset wasn't 4,096-aligned) failed outright with
/// EINVAL — silently read as "0 bytes = end of surface" by <see cref="AlignedDeviceStream.Read"/>'s own
/// short-read handling, which is exactly why carved bodies came out empty rather than throwing.
///
/// This file encodes that measured rule in a fake device (<see cref="FourKOnlyDevice"/>) so the
/// regression is provable without real hardware or luck-of-the-offset — <see cref="ApfsRawDeviceCarveTests"/>
/// is the real-hardware counterpart, which depends on a real carve hit landing on an unlucky size to
/// demonstrate the bug at all.
/// </summary>
public sealed class AlignedDeviceStreamTests
{
    [Fact]
    public void TryWrap_prefers_the_largest_working_block_size_not_the_smallest()
    {
        using var device = new FourKOnlyDevice(new byte[1 << 20]);

        var aligned = AlignedDeviceStream.TryWrap(device);

        Assert.NotNull(aligned);
        Assert.Equal(4096, aligned!.BlockSize);
    }

    [Fact]
    public void TryWrap_falls_through_to_512_when_the_device_refuses_4096()
    {
        using var device = new FiveTwelveOnlyDevice(new byte[1 << 16]);

        var aligned = AlignedDeviceStream.TryWrap(device);

        Assert.NotNull(aligned);
        Assert.Equal(512, aligned!.BlockSize); // proves the largest-first probe still falls through, not just prefers large
    }

    [Fact]
    public void Read_of_a_512_clean_4096_dirty_count_succeeds_through_a_4Kn_only_device()
    {
        var backing = new byte[1 << 20];
        new Random(2).NextBytes(backing);
        using var device = new FourKOnlyDevice(backing);
        var aligned = AlignedDeviceStream.TryWrap(device)!;

        // 4,608 is a clean multiple of 512 but not of 4,096 — exactly the shape that broke real carve
        // extraction (measured: a 434 KB JPEG's rounded read, a 977 KB PDF's).
        const int offset = 65536; // 4,096-aligned
        const int count = 4608;
        aligned.Seek(offset, SeekOrigin.Begin);
        var buf = new byte[count];

        int n = aligned.Read(buf, 0, count);

        Assert.Equal(count, n);
        Assert.Equal(backing.AsSpan(offset, count).ToArray(), buf);
    }

    [Fact]
    public async Task ReadAsync_of_a_whole_carve_hit_length_succeeds_through_a_4Kn_only_device()
    {
        // The exact production call shape: CarvingModule.ExtractAsync seeks once, then ReadAsync(Memory)
        // in a loop. 444,141 is the real JPEG length from the gate's demo fixture.
        var backing = new byte[2 << 20];
        new Random(3).NextBytes(backing);
        using var device = new FourKOnlyDevice(backing);
        var aligned = AlignedDeviceStream.TryWrap(device)!;

        const int offset = 0x100000; // 4,096-aligned
        const int count = 444_141;
        aligned.Seek(offset, SeekOrigin.Begin);
        var buf = new byte[count];

        int n = await aligned.ReadAsync(buf.AsMemory(0, count), CancellationToken.None);

        Assert.Equal(count, n);
        Assert.Equal(backing.AsSpan(offset, count).ToArray(), buf);
    }

    [Fact]
    public void Read_returns_every_in_bounds_block_when_a_wider_request_spans_past_the_true_end()
    {
        // N4, code review 2026-09-29: proves ReadChunkWithRetry, not just TryWrap's probe. The device has
        // exactly one real block; a wider request (spanning a second, nonexistent block) must still come
        // back with that whole first block via halving — not 0, which is how the raw-device carve-body
        // bug (§4.11) manifested: a real short read misread as end-of-surface.
        var real = new byte[4096];
        new Random(11).NextBytes(real);
        using var device = new SpansPastRealEndDevice(real);
        var aligned = AlignedDeviceStream.TryWrap(device)!;
        Assert.Equal(4096, aligned.BlockSize);

        aligned.Seek(0, SeekOrigin.Begin);
        var buf = new byte[6000];
        int n = aligned.Read(buf, 0, 6000);

        Assert.Equal(4096, n);
        Assert.Equal(real, buf.AsSpan(0, 4096).ToArray());
    }

    /// <summary>A device with real data for only <see cref="Length"/> bytes — throws on any read whose
    /// [offset, offset+count) spans past that point, the "Windows raw volume tail" shape
    /// AlignedDeviceStream's private ReadChunkWithRetry exists to recover from by halving toward a single
    /// block rather than giving up on the whole wide request.</summary>
    private sealed class SpansPastRealEndDevice : Stream
    {
        private readonly byte[] _real;
        private long _pos;
        public SpansPastRealEndDevice(byte[] real) => _real = real;

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _real.Length;
        public override long Position { get => _pos; set => _pos = value; }

        public override long Seek(long offset, SeekOrigin origin)
        {
            _pos = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _pos + offset,
                _ => _real.Length + offset,
            };
            return _pos;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos + count > _real.Length)
                throw new IOException("Invalid argument (simulated read spanning past the true end)");
            _real.AsSpan((int)_pos, count).CopyTo(buffer.AsSpan(offset, count));
            _pos += count;
            return count;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>A raw device that ONLY succeeds a read when the offset is 4,096-aligned AND (the count is
    /// ≤ 4,096 OR the count is itself a clean multiple of 4,096) — the exact rule measured on a real
    /// `hdiutil`-attached APFS container. Anything else throws IOException, matching the real EINVAL.</summary>
    private sealed class FourKOnlyDevice : Stream
    {
        private readonly byte[] _backing;
        private long _pos;
        public FourKOnlyDevice(byte[] backing) => _backing = backing;

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _backing.Length;
        public override long Position { get => _pos; set => _pos = value; }

        public override long Seek(long offset, SeekOrigin origin)
        {
            _pos = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _pos + offset,
                _ => _backing.Length + offset,
            };
            return _pos;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos % 4096 != 0 || (count > 4096 && count % 4096 != 0))
                throw new IOException("Invalid argument (simulated 4Kn-only raw device)");
            int available = (int)Math.Min(count, Math.Max(0, _backing.Length - _pos));
            if (available <= 0) return 0;
            _backing.AsSpan((int)_pos, available).CopyTo(buffer.AsSpan(offset, available));
            _pos += available;
            return available;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>A raw device that refuses any read wider than 512 bytes (the true opposite geometry from
    /// <see cref="FourKOnlyDevice"/>) — proves the largest-first probe in <see cref="AlignedDeviceStream.TryWrap"/>
    /// actually falls through to a smaller size on refusal, rather than only ever succeeding by starting
    /// large.</summary>
    private sealed class FiveTwelveOnlyDevice : Stream
    {
        private readonly byte[] _backing;
        private long _pos;
        public FiveTwelveOnlyDevice(byte[] backing) => _backing = backing;

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _backing.Length;
        public override long Position { get => _pos; set => _pos = value; }

        public override long Seek(long offset, SeekOrigin origin)
        {
            _pos = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _pos + offset,
                _ => _backing.Length + offset,
            };
            return _pos;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos % 512 != 0 || count > 512)
                throw new IOException("Invalid argument (simulated 512-only raw device)");
            int available = (int)Math.Min(count, Math.Max(0, _backing.Length - _pos));
            if (available <= 0) return 0;
            _backing.AsSpan((int)_pos, available).CopyTo(buffer.AsSpan(offset, available));
            _pos += available;
            return available;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
