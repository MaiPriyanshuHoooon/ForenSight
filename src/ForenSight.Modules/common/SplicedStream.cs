namespace ForenSight.Modules.Common;

/// <summary>
/// A read-only seekable view presenting several disjoint ranges of an underlying stream as one
/// contiguous run of bytes — the reassembled body of a fragmented file, without copying it.
///
/// Bifragment carving tests many candidate fragment pairs and discards almost all of them; materialising
/// each candidate would mean megabytes of memcpy per attempt. This lets the structural walkers run over
/// a candidate as if it were a real file, so only a candidate that actually passes gets materialised.
///
/// Every read seeks the inner stream first, which is the same invariant
/// <see cref="SignatureCarver"/> relies on — so this may share a handle with an in-progress carve.
/// </summary>
internal sealed class SplicedStream : Stream
{
    private readonly Stream _inner;
    private readonly (long Offset, long Length)[] _parts;
    private readonly long _length;
    private long _position;

    public SplicedStream(Stream inner, params (long Offset, long Length)[] parts)
    {
        _inner = inner;
        _parts = parts.Where(p => p.Length > 0).ToArray();
        _length = _parts.Sum(p => p.Length);
    }

    public override bool CanRead => true;
    public override bool CanSeek => true;
    public override bool CanWrite => false;
    public override long Length => _length;

    public override long Position
    {
        get => _position;
        set => _position = value < 0 ? 0 : value;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        if (_position >= _length || buffer.IsEmpty) return 0;

        // Locate the part holding _position. Parts are few (two, for bifragment), so a scan is fine.
        long walked = 0;
        foreach (var (partOffset, partLength) in _parts)
        {
            if (_position < walked + partLength)
            {
                long into = _position - walked;
                int take = (int)Math.Min(buffer.Length, partLength - into);
                _inner.Seek(partOffset + into, SeekOrigin.Begin);
                int n = _inner.Read(buffer[..take]);
                _position += n;
                return n;
            }
            walked += partLength;
        }
        return 0;
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        _position = origin switch
        {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => _position + offset,
            SeekOrigin.End => _length + offset,
            _ => _position,
        };
        if (_position < 0) _position = 0;
        return _position;
    }

    public override void Flush() { }
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
