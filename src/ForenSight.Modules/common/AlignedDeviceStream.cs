namespace ForenSight.Modules.Common;

/// <summary>
/// Read-only, seekable view over a raw device whose reads MUST be block-aligned.
///
/// A macOS character device (<c>/dev/rdiskN</c>) rejects any read whose byte offset OR length is not a
/// multiple of the device block size with EINVAL — measured on a real host (2026-09-12): offset 3 fails,
/// and so does a 100-byte read at offset 512. A Windows raw volume handle behaves identically
/// (<c>\\.\C:</c> → ERROR_INVALID_PARAMETER). Consumers that read at natural offsets — the signature
/// carver's sliding window resuming just past a header, carved-body extraction, the allocation-map
/// reader — therefore cannot address a raw device at all without this layer: the first unaligned read
/// throws and takes the whole collector down mid-scan (which is exactly what the first real-host carve
/// did, at offset 0x88800c).
///
/// Every read here is widened to block bounds through a scratch buffer and the wanted slice copied out.
/// Same mechanism as <c>WindowsRawVolumeReader.RunStream.ReadSectorAligned</c>, which is private and
/// NTFS-run-specific; this is the general form for whole-device readers.
/// </summary>
internal sealed class AlignedDeviceStream : Stream
{
    private readonly Stream _inner;
    private readonly int _block;
    private byte[] _scratch = Array.Empty<byte>();
    private long _position;

    private AlignedDeviceStream(Stream inner, int block)
    {
        _inner = inner;
        _block = block;
    }

    /// <summary>The block size the device actually accepts, probed rather than assumed — 512 is the
    /// common case but a 4Kn disk demands 4,096 and a hardcoded 512 would fail every read on one.</summary>
    public int BlockSize => _block;

    /// <summary>Probe for an accepted block size (512…4096) and wrap. Returns null when even a
    /// 4,096-byte aligned read at offset 0 fails — the device is not readable at all, which a caller
    /// must DISCLOSE, never report as an empty surface.</summary>
    public static AlignedDeviceStream? TryWrap(Stream inner)
    {
        var probe = new byte[4096];
        for (int block = 512; block <= 4096; block *= 2)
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
            int n;
            // The final block of a device can be short OR refuse the read outright; both mean
            // end-of-surface here, which is a short read to the caller, never an exception.
            try { n = _inner.Read(_scratch, filled, alignedCount - filled); }
            catch (Exception ex) when (ex is IOException or ArgumentException) { break; }
            if (n <= 0) break;
            filled += n;
        }
        if (filled <= lead) return 0;

        int usable = Math.Min(count, filled - lead);
        _scratch.AsSpan(lead, usable).CopyTo(buffer.AsSpan(offset, usable));
        _position += usable;
        return usable;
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
