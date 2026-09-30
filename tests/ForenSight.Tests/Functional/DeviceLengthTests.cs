using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// <see cref="DeviceLength"/> — the fix for the Real-Host Verification Gate bug where a raw device on
/// every OS this ships to answers neither <c>Stream.Length</c> nor <c>Seek(End)</c>, so
/// <c>AllocationMap.Read</c> refused on every real disk while passing every synthetic/loopback test.
///
/// What CAN be unit-tested without a real block device: the three-tier fallback order (Length → Seek end
/// → OS ioctl), and that the OS-specific ioctl call itself is wired correctly by running it against a
/// REGULAR file's handle — ioctl-class device queries are universally refused on a non-device fd, and
/// the point of this test is that the refusal comes back as a clean -1, not a crash.
///
/// What this file CANNOT catch, proven the hard way: a regular file's ioctl fails with ENOTTY before the
/// kernel ever touches the argument pointer, so these tests kept passing straight through a real bug —
/// darwin-arm64 passes ioctl's variadic argument on the STACK, and the original 3-fixed-arg DllImport put
/// it in a register instead, which only shows up once the kernel actually reads/writes through that
/// pointer (a real device). That crashed the real V5 run (SIGSEGV, stack corrupted) while every test in
/// this file stayed green. <see cref="ApfsRealDeviceTests"/> exercises a genuine raw character device (no
/// sudo needed — <c>hdiutil attach -nomount</c>) for exactly the case a regular file cannot reach.
/// </summary>
public sealed class DeviceLengthTests
{
    [Fact]
    public void Probe_returns_a_seekable_streams_length_directly()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "file.bin");
        File.WriteAllBytes(path, new byte[12_345]);

        using var fs = File.OpenRead(path);
        Assert.Equal(12_345, DeviceLength.Probe(fs));
    }

    [Fact]
    public void Probe_falls_back_to_seek_end_when_length_is_unsupported()
    {
        using var inner = new MemoryStream(new byte[777]);
        using var s = new LengthThrowsStream(inner);

        Assert.Equal(777, DeviceLength.Probe(s));
    }

    [Fact]
    public void Probe_returns_negative_one_when_length_seek_and_handle_all_fail()
    {
        using var s = new NothingAnswersStream();

        Assert.Equal(-1, DeviceLength.Probe(s));
    }

    [Fact]
    public void MacOs_ioctl_against_a_regular_files_handle_returns_negative_one_not_a_crash()
    {
        if (!OperatingSystem.IsMacOS()) return;

        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "not-a-device.bin");
        File.WriteAllBytes(path, new byte[1]);
        using var fs = File.OpenRead(path);

        // ioctl(fd, DKIOCGETBLOCKSIZE, …) on a plain file returns ENOTTY ("Inappropriate ioctl for
        // device") — verified on this host by compiling a standalone probe against a regular file before
        // this test was written. The bar here is "returns -1 cleanly", never "throws".
        var ex = Record.Exception(() => DeviceLength.MacOsBlockDeviceLength(fs.SafeFileHandle));
        Assert.Null(ex);
        Assert.Equal(-1, DeviceLength.MacOsBlockDeviceLength(fs.SafeFileHandle));
    }

    [Fact]
    public void Linux_ioctl_against_a_regular_files_handle_returns_negative_one_not_a_crash()
    {
        if (!OperatingSystem.IsLinux()) return;

        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "not-a-device.bin");
        File.WriteAllBytes(path, new byte[1]);
        using var fs = File.OpenRead(path);

        var ex = Record.Exception(() => DeviceLength.LinuxBlockDeviceLength(fs.SafeFileHandle));
        Assert.Null(ex);
        Assert.Equal(-1, DeviceLength.LinuxBlockDeviceLength(fs.SafeFileHandle));
    }

    [Fact]
    public void Windows_ioctl_against_a_regular_files_handle_returns_negative_one_not_a_crash()
    {
        if (!OperatingSystem.IsWindows()) return;

        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "not-a-device.bin");
        File.WriteAllBytes(path, new byte[1]);
        using var fs = File.OpenRead(path);

        var ex = Record.Exception(() => DeviceLength.WindowsDiskLength(fs.SafeFileHandle));
        Assert.Null(ex);
        Assert.Equal(-1, DeviceLength.WindowsDiskLength(fs.SafeFileHandle));
    }

    /// <summary>Length always throws NotSupportedException (matching a raw character device's own
    /// FileStream.Length behaviour) but Seek/Read work normally — forces Probe() past the first tier.</summary>
    private sealed class LengthThrowsStream : Stream
    {
        private readonly MemoryStream _inner;
        public LengthThrowsStream(MemoryStream inner) => _inner = inner;
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _inner.Position; set => _inner.Position = value; }
        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override void Flush() => _inner.Flush();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>Length and Seek both throw, and this is neither a FileStream nor an AlignedDeviceStream —
    /// forces Probe() all the way to "no handle to ioctl against", which must return -1, never throw.</summary>
    private sealed class NothingAnswersStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => 0;
        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
