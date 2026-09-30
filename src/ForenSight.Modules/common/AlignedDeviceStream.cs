namespace ForenSight.Modules.Common;

/// <summary>
/// Read-only, seekable view over a raw device whose reads MUST be block-aligned (a macOS character
/// device or a Windows raw volume handle both reject an unaligned offset/length outright — measured on
/// real hosts; see docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4.11 for the block-size-probe bug this file
/// once had and its fix). Every read here is widened to block bounds through a scratch buffer and the
/// wanted slice copied out — the general form of <c>WindowsRawVolumeReader.RunStream.ReadSectorAligned</c>,
/// which is private and NTFS-run-specific.
/// </summary>
internal sealed class AlignedDeviceStream : Stream
{
    private readonly Stream _inner;
    private readonly int _block;
    private byte[] _scratch = Array.Empty<byte>();
    private long _position;

    /// <summary>N5 (security audit 2026-09-29): count of chunk reads that only succeeded after
    /// <see cref="ReadChunkWithRetry"/> halved the request at least once — a raw device refusing an
    /// in-bounds-but-oversized read, recovered rather than lost.</summary>
    public long RecoveredChunkCount { get; private set; }

    /// <summary>Count of chunk reads that were abandoned entirely — the device refused even a single
    /// block — which is exactly how a mid-disk I/O error ends the surface early rather than at its true
    /// end; distinct from the ordinary "ran off the end of a shorter device" zero-length read.</summary>
    public long AbandonedChunkCount { get; private set; }

    /// <summary>The message of the most recent read failure that triggered a retry or an abandonment —
    /// the CAUSE the footprint discloses alongside the counts above. Null until the first one happens.</summary>
    public string? LastReadFailureReason { get; private set; }

    private AlignedDeviceStream(Stream inner, int block)
    {
        _inner = inner;
        _block = block;
    }

    /// <summary>The block size the device actually accepts, probed rather than assumed — 512 is the
    /// common case but a 4Kn disk demands 4,096 and a hardcoded 512 would fail every read on one.</summary>
    public int BlockSize => _block;

    /// <summary>The wrapped device's own file handle, for <see cref="DeviceLength"/>'s ioctl fallback —
    /// this stream's own <see cref="Length"/> just forwards to the inner stream's (usually unreadable on
    /// a raw device), so a caller that needs the OS-ioctl path must reach past this wrapper for it.</summary>
    public Microsoft.Win32.SafeHandles.SafeFileHandle? SafeFileHandle => (_inner as FileStream)?.SafeFileHandle;

    /// <summary>Probe for an accepted block size (4,096…512, LARGEST first — see §4.11 for why smallest-
    /// first found the wrong answer on a real device) and wrap. Returns null when even a 512-byte aligned
    /// read at offset 0 fails — the device is not readable at all, which a caller must DISCLOSE, never
    /// report as an empty surface.</summary>
    public static AlignedDeviceStream? TryWrap(Stream inner)
    {
        var probe = new byte[4096];
        for (int block = 4096; block >= 512; block /= 2)
        {
            try
            {
                inner.Seek(0, SeekOrigin.Begin);
                if (inner.Read(probe, 0, block) > 0)
                    return new AlignedDeviceStream(inner, block);
            }
            catch (Exception ex) when (ex is IOException or ArgumentException) { }
        }
        return null;
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (count <= 0) return 0;
        long alignedStart = _position - _position % _block;
        int lead = (int)(_position - alignedStart);
        int alignedCount = (lead + count + _block - 1) / _block * _block;
        if (_scratch.Length < alignedCount) _scratch = new byte[alignedCount];

        _inner.Seek(alignedStart, SeekOrigin.Begin);
        int filled = 0;
        while (filled < alignedCount)
        {
            int n = ReadChunkWithRetry(filled, alignedCount - filled);
            if (n <= 0) break;
            filled += n;
        }
        if (filled <= lead) return 0;

        int usable = Math.Min(count, filled - lead);
        _scratch.AsSpan(lead, usable).CopyTo(buffer.AsSpan(offset, usable));
        _position += usable;
        return usable;
    }

    /// <summary>Read up to <paramref name="wantBytes"/> (already a <see cref="_block"/> multiple) into
    /// <see cref="_scratch"/> at <paramref name="scratchOffset"/>, halving the request (rounded back down
    /// to a block multiple) and retrying if the device refuses it outright, down to one block before
    /// giving up. A Windows raw volume can refuse a read that starts in-bounds but SPANS past the true
    /// end — halving recovers the last real block instead of silently treating the whole chunk as
    /// end-of-surface. 0 means genuinely no more surface, never an exception.</summary>
    private int ReadChunkWithRetry(int scratchOffset, int wantBytes)
    {
        int originalWant = wantBytes;
        bool failedAtLeastOnce = false;
        while (wantBytes >= _block)
        {
            try
            {
                int n = _inner.Read(_scratch, scratchOffset, wantBytes);
                if (wantBytes < originalWant) RecoveredChunkCount++; // succeeded only after at least one halving
                return n;
            }
            catch (Exception ex) when (ex is IOException or ArgumentException)
            {
                LastReadFailureReason = ex.Message;
                failedAtLeastOnce = true;
                wantBytes /= 2;
                wantBytes -= wantBytes % _block;
            }
        }
        if (failedAtLeastOnce) AbandonedChunkCount++; // refused even a single block — not a natural short request
        return 0;
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        _position = origin switch
        {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => _position + offset,
            _ => Length + offset,
        };
        return _position;
    }

    public override long Length
    {
        get { try { return _inner.Length; } catch (Exception ex) when (ex is IOException or NotSupportedException) { return 0; } }
    }

    public override long Position { get => _position; set => _position = value; }
    public override bool CanRead => true;
    public override bool CanSeek => true;
    public override bool CanWrite => false;
    public override void Flush() { }
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }
}
