using System.Runtime.InteropServices;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MemKeys;

/// <summary>Finds what a key may be proven against, inside the selected volume only (MountBoundary): the target's backing device and a few candidate container files.</summary>
internal static class ProofSources
{
    private static readonly string[] ContainerExt = { ".hc", ".tc", ".vc", ".vol", ".img", ".bin", ".dat", ".container", ".raw", "" };
    private const int MaxContainers = 64;

    public static List<ProofSource> Find(string target, HostOs os, bool wantContainers, out string note)
    {
        var list = new List<ProofSource>();
        note = "";
        try
        {
            if (os == HostOs.Linux) list.AddRange(LinuxDevices(target, out note));
            else if (os == HostOs.Windows && OperatingSystem.IsWindows()) list.AddRange(WindowsPartition(target, out note));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            note = $"the selected volume's device could not be resolved ({ex.GetType().Name})";
        }
        if (wantContainers)
            foreach (var f in ContainerCandidates(target))
                list.Add(new ProofSource(f, () => Safe(() => ReadOnlyOpen.Open(f)), true));
        return list;
    }

    private static Stream? Safe(Func<Stream> open)
    {
        try { return open(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }
    }

    // ---- Linux: the mount holding --target -> its backing devices, walking device-mapper slaves ----

    internal static IEnumerable<ProofSource> LinuxDevices(string target, out string note)
    {
        note = "";
        var t = Path.GetFullPath(target);
        if (t.Length > 1) t = t.TrimEnd('/');
        string? best = null, source = null;
        foreach (var line in File.ReadLines("/proc/self/mountinfo"))
        {
            var dash = line.IndexOf(" - ", StringComparison.Ordinal);
            if (dash < 0) continue;
            var left = line[..dash].Split(' ');
            var right = line[(dash + 3)..].Split(' ');
            if (left.Length < 5 || right.Length < 2) continue;
            var mp = left[4].Replace("\\040", " ");
            if (!(t == mp || mp == "/" || t.StartsWith(mp.TrimEnd('/') + "/", StringComparison.Ordinal))) continue;
            if (best is null || mp.Length >= best.Length) { best = mp; source = right[1]; }
        }
        if (source is null || !source.StartsWith("/dev/", StringComparison.Ordinal)) { note = "the selected volume is not on a block device"; return Array.Empty<ProofSource>(); }
        var real = new FileInfo(source).ResolveLinkTarget(true)?.FullName ?? source;
        var leaves = new List<string>();
        var sawDm = false;
        void Walk(string name, int depth)
        {
            var slaves = Directory.Exists($"/sys/class/block/{name}/slaves") ? Directory.GetDirectories($"/sys/class/block/{name}/slaves").Select(Path.GetFileName).ToList() : new List<string?>();
            if (Directory.Exists($"/sys/class/block/{name}/dm")) sawDm = true;
            if (slaves.Count == 0 || depth > 6) { leaves.Add("/dev/" + name); return; }
            foreach (var s in slaves) Walk(s!, depth + 1);
        }
        Walk(Path.GetFileName(real), 0);
        if (!sawDm) { note = "the selected volume is not on a device-mapper device, so no encrypted layer was available to prove keys against"; return Array.Empty<ProofSource>(); }
        // A block device: ReadOnlyOpen refuses non-regular files, so open it read-only directly (a device node's access time is not evidence).
        return leaves.Distinct().Select(d => new ProofSource(d, () => Safe(() => new FileStream(d, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))));
    }

    // ---- Windows: the volume's disk extent, opened as the physical drive because the volume device would return plaintext ----

    private static IEnumerable<ProofSource> WindowsPartition(string target, out string note)
    {
        note = "";
        var dev = RawVolume.DevicePath(target);
        if (dev is null) { note = "the selected volume has no local device"; return Array.Empty<ProofSource>(); }
        using var vol = new FileStream(dev, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var outBuf = new byte[64];
        if (!DeviceIoControl(vol.SafeFileHandle, 0x560000, IntPtr.Zero, 0, outBuf, outBuf.Length, out _, IntPtr.Zero))
        { note = "the selected volume's disk extents could not be read"; return Array.Empty<ProofSource>(); }
        if (BitConverter.ToUInt32(outBuf, 0) != 1) { note = "the selected volume spans several disks, which is not supported for key proof"; return Array.Empty<ProofSource>(); }
        var disk = BitConverter.ToUInt32(outBuf, 8);
        var start = BitConverter.ToInt64(outBuf, 16);
        var len = BitConverter.ToInt64(outBuf, 24);
        var path = $@"\\.\PhysicalDrive{disk}";
        return new[] { new ProofSource($"{RawVolume.DriveLetter(target)}: ({path})", () => Safe(() => OpenExtent(path, start, len))) };
    }

    private static Stream OpenExtent(string path, long start, long len)
    {
        var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Stream inner = (Stream?)AlignedDeviceStream.TryWrap(fs) ?? fs;
        return new ExtentStream(inner, start, len);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle h, uint code, IntPtr inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr overlapped);

    /// <summary>A read-only window onto part of a device.</summary>
    internal sealed class ExtentStream : Stream
    {
        private readonly Stream _inner; private readonly long _start, _len; private long _pos;
        public ExtentStream(Stream inner, long start, long len) { _inner = inner; _start = start; _len = len; }
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = (int)Math.Min(count, Math.Max(0, _len - _pos));
            if (n == 0) return 0;
            _inner.Position = _start + _pos;
            var got = _inner.Read(buffer, offset, n);
            _pos += got;
            return got;
        }
        public override long Seek(long offset, SeekOrigin origin) => _pos = origin switch { SeekOrigin.Begin => offset, SeekOrigin.Current => _pos + offset, _ => _len + offset };
        public override long Length => _len;
        public override long Position { get => _pos; set => _pos = value; }
        public override bool CanRead => true; public override bool CanSeek => true; public override bool CanWrite => false;
        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) _inner.Dispose(); base.Dispose(disposing); }
    }

    // ---- container files: a bounded look in the user's own folders, never a walk of the volume ----

    internal static IEnumerable<string> ContainerCandidates(string target)
    {
        var roots = new List<string>();
        foreach (var home in new[] { "Users", "home" })
        {
            var h = Path.Combine(target, home);
            if (!Directory.Exists(h)) continue;
            foreach (var u in Safe2(() => Directory.GetDirectories(h)))
                foreach (var sub in new[] { "Desktop", "Documents", "Downloads", "" })
                    roots.Add(string.IsNullOrEmpty(sub) ? u : Path.Combine(u, sub));
        }
        var seen = 0;
        foreach (var r in roots.Where(Directory.Exists))
            foreach (var f in Safe2(() => Directory.GetFiles(r)))
            {
                var info = new FileInfo(f);
                if (info.Length < 2 * 1024 * 1024 || info.Length % 512 != 0 || !ContainerExt.Contains(info.Extension.ToLowerInvariant())) continue;
                yield return f;
                if (++seen >= MaxContainers) yield break;
            }
    }

    private static string[] Safe2(Func<string[]> f)
    {
        try { return f(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Array.Empty<string>(); }
    }
}
