using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Self-carve guard (docs/PLAN-CARVING-PRECISION.md rule 1). Carved bodies are written to --output; if --output sits
/// on the device being carved, the writes overwrite the very free space being recovered and the next sweep re-finds
/// the tool's own output (30% of a measured Linux carve). Devices are compared, never paths, and the guard FAILS
/// CLOSED: an output device that cannot be resolved refuses the run. Runs before any directory is created.
/// </summary>
internal static class CarveGuard
{
    internal readonly record struct Result(bool Refuse, string Reason);

    /// <summary>The pure decision: every id of the carve surface against every id the output's volume occupies.</summary>
    internal static Result Evaluate(IReadOnlySet<string> surface, IReadOnlySet<string>? output, bool memoryBacked, string surfaceLabel, string outputLabel)
    {
        if (memoryBacked) return new(false, $"--output is on a RAM-backed filesystem ({outputLabel}), which cannot hold the carved surface");
        if (output is not { Count: > 0 } || surface.Count == 0)
            return new(true, "could not prove --output is on a different device than the carve surface " +
                             $"(surface {surfaceLabel}; output {outputLabel})");
        var shared = surface.Intersect(output, StringComparer.OrdinalIgnoreCase).ToList();
        return shared.Count > 0
            ? new(true, $"--output is on {outputLabel}, the same device as the carve surface {surfaceLabel} (shared: {string.Join(", ", shared)})")
            : new(false, $"--output ({outputLabel}) is on a different device than the carve surface ({surfaceLabel})");
    }

    /// <summary>Raw-device surfaces only: an image-file target cannot be overwritten by writes to --output.</summary>
    internal static async Task<Result> CheckAsync(string moduleId, CollectionContext context, string surfacePath, CancellationToken ct)
    {
        try
        {
            var output = CanonicalPath(ExistingAncestor(Path.GetFullPath(context.OutputDirectory)));   // a symlinked --output must be judged by where it lands
            return context.HostOs switch
            {
                HostOs.Linux => Linux(surfacePath, output),
                HostOs.MacOS => await MacAsync(moduleId, context, surfacePath, output, ct),
                HostOs.Windows => Windows(surfacePath, output),
                _ => new Result(true, "could not prove --output is on a different device than the carve surface (unsupported OS)"),
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            return new Result(true, $"could not prove --output is on a different device than the carve surface ({ex.GetType().Name})");
        }
    }

    // --output may not exist yet; its nearest existing ancestor is on the same device it will be created on.
    internal static string ExistingAncestor(string path)
    {
        var p = path;
        while (!Directory.Exists(p) && Path.GetDirectoryName(p) is { Length: > 0 } parent) p = parent;
        return p;
    }

    /// <summary>The path with every symlink / junction resolved component by component, so --output is judged by the device it really lands on.</summary>
    internal static string CanonicalPath(string path, int depth = 0)
    {
        if (depth > 40) throw new IOException("too many symbolic links while resolving --output");
        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full) ?? "";
        var parts = full[root.Length..].Split(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries);
        var cur = root;
        for (var i = 0; i < parts.Length; i++)
        {
            var next = Path.Combine(cur, parts[i]);
            FileSystemInfo fi = Directory.Exists(next) ? new DirectoryInfo(next) : new FileInfo(next);
            if (fi.LinkTarget is { } target)
            {
                var resolved = Path.GetFullPath(target, cur);
                var rest = string.Join(Path.DirectorySeparatorChar, parts[(i + 1)..]);
                return CanonicalPath(rest.Length > 0 ? Path.Combine(resolved, rest) : resolved, depth + 1);
            }
            cur = next;
        }
        return cur;
    }

    // ---- Linux ----------------------------------------------------------------------------------

    private static Result Linux(string surface, string output)
    {
        var mount = LinuxDeletedCollector.ResolveMount(output);
        if (mount is null)
            return new Result(true, $"could not prove --output is on a different device than the carve surface (no mountinfo row holds '{output}')");
        string[]? swaps = null;
        try { swaps = File.ReadAllLines("/proc/swaps"); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return LinuxDecide(surface, mount.Value.Source, mount.Value.FsType, mount.Value.MajMin, "/sys", p => LinuxDeletedCollector.ResolveMount(p), swaps);
    }

    internal readonly record struct MountRow(string Source, string FsType, string MajMin);

    private static bool IsMemoryFs(string fsType) => fsType is "tmpfs" or "ramfs";

    /// <param name="majMin">mountinfo's major:minor of the output's filesystem; /sys/dev/block/MAJ:MIN names the real device even for /dev/root.</param>
    /// <param name="sysRoot">"/sys" on a host; a fake tree in tests.</param>
    /// <param name="resolveMount">Mount row holding a path; needed to follow a loop device's backing file. Null = backing files cannot be followed, so a loop output is refused.</param>
    /// <param name="swaps">/proc/swaps lines; a RAM-backed output is refused when it can be swapped onto the carve surface.</param>
    internal static Result LinuxDecide(string surfaceNode, string source, string fsType, string majMin, string sysRoot,
        Func<string, (string Source, string FsType, string MajMin)?>? resolveMount = null, IEnumerable<string>? swaps = null)
    {
        var surfaceName = NodeName(surfaceNode);
        var classBlock = Path.Combine(sysRoot, "class", "block");
        if (IsMemoryFs(fsType))
        {
            // L3: tmpfs pages can be swapped out, and a swap area on the carve surface would be overwritten by output.
            if (swaps is null) return new(true, $"--output is on {fsType} '{source}' and /proc/swaps is unreadable, so swap on the carve surface cannot be ruled out");
            if (SwapOnSurface(swaps, surfaceName, sysRoot, classBlock, resolveMount) is { } swapReason)
                return new(true, $"--output is on {fsType} '{source}' but {swapReason}");
            return Evaluate(new HashSet<string>(), null, true, surfaceNode, $"{fsType} '{source}'");
        }
        var name = NameFromMajMin(sysRoot, majMin)
                   ?? (source.StartsWith("/dev/", StringComparison.Ordinal) && Directory.Exists(Path.Combine(classBlock, NodeName(source))) ? NodeName(source) : null);
        if (name is null)   // FAIL CLOSED: no sysfs entry means the device cannot be tied to the surface
            return new(true, $"could not prove --output is on a different device than the carve surface ('{source}' [{fsType}, {majMin}] has no entry in sysfs)");

        var backings = new List<string>();
        var ids = Ancestry(name, classBlock, out var complete, backings);
        if (!complete) return new(true, $"could not prove --output is on a different device than the carve surface (the stack under '{source}' is deeper than the walk limit)");

        // M4: a loop device's backing file may itself sit on the carve surface; follow it (and any loop under it).
        for (var hops = 0; backings.Count > hops; hops++)
        {
            if (hops >= 16) return new(true, "could not prove --output is on a different device than the carve surface (too many nested loop devices)");
            if (resolveMount is null) return new(true, $"could not prove --output is on a different device than the carve surface (loop backing file '{backings[hops]}' cannot be followed)");
            (string Source, string FsType, string MajMin)? row;
            try { row = resolveMount(CanonicalPath(backings[hops])); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { row = null; }
            if (row is null) return new(true, $"could not prove --output is on a different device than the carve surface (loop backing file '{backings[hops]}' is not on any known mount)");
            if (IsMemoryFs(row.Value.FsType)) continue;
            var n2 = NameFromMajMin(sysRoot, row.Value.MajMin)
                     ?? (row.Value.Source.StartsWith("/dev/", StringComparison.Ordinal) && Directory.Exists(Path.Combine(classBlock, NodeName(row.Value.Source))) ? NodeName(row.Value.Source) : null);
            if (n2 is null) return new(true, $"could not prove --output is on a different device than the carve surface (loop backing file '{backings[hops]}' sits on '{row.Value.Source}', which has no sysfs entry)");
            ids.UnionWith(Ancestry(n2, classBlock, out var c2, backings));
            if (!c2) return new(true, "could not prove --output is on a different device than the carve surface (the stack under a loop backing file is deeper than the walk limit)");
        }
        return Evaluate(new HashSet<string> { surfaceName }, ids, false, surfaceNode, $"{source} [{fsType}] ({name})");
    }

    // A swap device, or a swap file whose filesystem sits on the surface, means RAM-backed output can land on the carve surface.
    private static string? SwapOnSurface(IEnumerable<string> swaps, string surfaceName, string sysRoot, string classBlock,
        Func<string, (string Source, string FsType, string MajMin)?>? resolveMount)
    {
        foreach (var line in swaps.Skip(1))
        {
            var f = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (f.Length == 0) continue;
            var path = LinuxDeletedCollector.UnescapeMountinfo(f[0]);
            string? dev = path.StartsWith("/dev/", StringComparison.Ordinal) ? NodeName(path) : null;
            if (dev is null)
            {
                var row = resolveMount?.Invoke(path);
                dev = row is null ? null : NameFromMajMin(sysRoot, row.Value.MajMin) ?? (row.Value.Source.StartsWith("/dev/", StringComparison.Ordinal) ? NodeName(row.Value.Source) : null);
            }
            if (dev is null) return $"swap area '{path}' could not be tied to a device, so it cannot be proven off the carve surface";
            if (Ancestry(dev, classBlock, out var ok).Contains(surfaceName) || !ok) return $"swap area '{path}' is on the carve surface";
        }
        return null;
    }

    private static string? NameFromMajMin(string sysRoot, string majMin)
    {
        if (string.IsNullOrEmpty(majMin) || majMin.Any(c => !(char.IsDigit(c) || c == ':'))) return null;
        var link = Path.Combine(sysRoot, "dev", "block", majMin);
        if (!Directory.Exists(link)) return null;
        var real = Directory.ResolveLinkTarget(link, true)?.FullName ?? link;
        return Path.GetFileName(real.TrimEnd(Path.DirectorySeparatorChar));
    }

    private static string NodeName(string node) => (File.Exists(node) ? File.ResolveLinkTarget(node, true)?.Name : null) ?? Path.GetFileName(node);

    internal static HashSet<string> Ancestry(string name, string sysClassBlock) => Ancestry(name, sysClassBlock, out _);

    /// <summary>The device, its partition's parent disk, and (recursively) everything it is stacked on (LVM, dm-crypt, md); loop backing files are collected into
    /// <paramref name="backingFiles"/>. Empty when the device has no sysfs entry; <paramref name="complete"/> is false when the node limit cut the walk short.</summary>
    internal static HashSet<string> Ancestry(string name, string sysClassBlock, out bool complete, List<string>? backingFiles = null)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        complete = true;
        if (!Directory.Exists(Path.Combine(sysClassBlock, name))) return seen;
        var todo = new Stack<string>();
        todo.Push(name);
        while (todo.Count > 0 && seen.Count < 64)
        {
            var n = todo.Pop();
            if (!seen.Add(n)) continue;
            var dir = Path.Combine(sysClassBlock, n);
            if (!Directory.Exists(dir)) continue;
            var real = Directory.ResolveLinkTarget(dir, true)?.FullName ?? dir;
            if (File.Exists(Path.Combine(real, "partition")) && Path.GetFileName(Path.GetDirectoryName(real)) is { Length: > 0 } disk)
                todo.Push(disk);
            var slaves = Path.Combine(real, "slaves");
            if (Directory.Exists(slaves))
                foreach (var e in Directory.GetFileSystemEntries(slaves)) todo.Push(Path.GetFileName(e));
            var loop = Path.Combine(real, "loop", "backing_file");
            if (backingFiles is not null && File.Exists(loop))
                try { backingFiles.Add(File.ReadAllText(loop).Trim()); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { complete = false; }
        }
        if (todo.Count > 0) complete = false;
        return seen;
    }

    // ---- macOS ----------------------------------------------------------------------------------

    private static async Task<Result> MacAsync(string moduleId, CollectionContext context, string surface, string output, CancellationToken ct)
    {
        var r = await MacDeletedCollector.ResolvePathAsync(moduleId, context, output, ct, "--output (carve guard)");
        return r is null
            ? new Result(true, $"could not prove --output is on a different device than the carve surface (no volume resolved for '{output}')")
            : MacDecide(surface, r.Value.RawDevice, r.Value.VolumeDevice, r.Value.PhysicalStore, r.Value.DiskImage);
    }

    private static readonly Regex WholeDisk = new(@"^disk\d+", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    internal static string MacNorm(string node)
    {
        var n = node.StartsWith("/dev/", StringComparison.Ordinal) ? node["/dev/".Length..] : node;
        return n.StartsWith("rdisk", StringComparison.Ordinal) ? n[1..] : n;
    }

    // The surface equals the output's container, its volume, the container's physical store, or that store's whole disk;
    // a surface APFS volume (diskNsM) is also widened to its container diskN, which is what the output volume lives in.
    internal static Result MacDecide(string surfaceNode, string containerRawDevice, string? volumeDevice, string? physicalStore, bool diskImageOutput = false)
    {
        // M4: an output on a mounted disk image (DMG, sparsebundle) is backed by a file that may sit on the carve surface; that chain is not followed, so refuse.
        if (diskImageOutput)
            return new(true, $"could not prove --output is on a different device than the carve surface ({volumeDevice ?? containerRawDevice} is a disk-image device whose backing file may be on the surface)");
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in new[] { MacNorm(containerRawDevice), volumeDevice })
        {
            if (string.IsNullOrEmpty(d)) continue;
            ids.Add(d);
            if (WholeDisk.Match(d) is { Success: true } m) ids.Add(m.Value);
        }
        if (!string.IsNullOrEmpty(physicalStore)) ids.Add(physicalStore);
        var label = $"{volumeDevice ?? containerRawDevice} (container {MacNorm(containerRawDevice)}, store {physicalStore ?? "n/a"})";
        var surface = MacNorm(surfaceNode);

        var withStoreDisk = new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);   // the store's whole disk only matches the surface as named, never a widened one
        if (physicalStore is not null && WholeDisk.Match(physicalStore) is { Success: true } sm) withStoreDisk.Add(sm.Value);
        var direct = Evaluate(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { surface }, withStoreDisk, false, surfaceNode, label);
        if (direct.Refuse) return direct;
        return WholeDisk.Match(surface) is { Success: true } w && w.Value != surface
            ? Evaluate(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { w.Value }, ids, false, surfaceNode, label)
            : direct;
    }

    // ---- Windows --------------------------------------------------------------------------------

    private static readonly Regex PhysicalDrive = new(@"^\\\\[.?]\\PhysicalDrive(\d+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static readonly Regex VolumeGuid = new(@"^\\\\[.?]\\(Volume\{[0-9a-fA-F-]+\})\\?$", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>Ids of a surface we can name (drive letter, volume GUID, PhysicalDriveN); null for anything else, which the guard refuses.</summary>
    internal static HashSet<string>? WindowsSurfaceIds(string surface, Func<string, string?> volumeGuidOfLetter)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (PhysicalDrive.Match(surface) is { Success: true } pd) { ids.Add("disk:" + pd.Groups[1].Value); return ids; }
        if (VolumeGuid.Match(surface) is { Success: true } vg) { ids.Add(@"\\?\" + vg.Groups[1].Value); return ids; }
        var bare = surface.StartsWith(@"\\.\", StringComparison.Ordinal) || surface.StartsWith(@"\\?\", StringComparison.Ordinal) ? surface[4..] : surface;
        if (bare.TrimEnd('\\') is { Length: 2 } drive && RawVolume.DriveLetter(drive) is { } letter)
        {
            ids.Add(letter + ":");
            if (volumeGuidOfLetter(letter) is { } g) ids.Add(g.TrimEnd('\\'));
            return ids;
        }
        return null;   // e.g. \\.\HarddiskVolume3 or \\?\GLOBALROOT\Device\...: cannot be tied to an output volume, so over-refuse
    }

    private static Result Windows(string surface, string output)
    {
        var surfaceIds = WindowsSurfaceIds(surface, l => WindowsVolumeIdentity.TryGetVolumeGuidPath($"{l}:\\"));
        if (surfaceIds is null)
            return new(true, $"could not prove --output is on a different device than the carve surface ('{surface}' is not a drive letter, volume GUID or PhysicalDriveN)");

        // M5: ask the OS where the output directory REALLY is (a handle resolves every junction, symlink and mount point); path strings cannot.
        var final = WindowsFinalPath(output);
        if (final is null)
            return new(true, $"could not prove --output is on a different device than the carve surface (no final path for '{output}')");
        var outGuid = WindowsVolumeIdentity.TryGetVolumeGuidPath(final)?.TrimEnd('\\');
        var outIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (outGuid is not null)
        {
            outIds.Add(outGuid);
            var plain = final.StartsWith(@"\\?\", StringComparison.Ordinal) ? final[4..] : final;
            if (RawVolume.DriveLetter(plain) is { } l) outIds.Add(l + ":");
            var disks = StorageMediaProbe.DiskNumbersOf(outGuid);
            if (disks is null) return new(true, $"could not prove --output is on a different device than the carve surface (disk extents of {outGuid} unreadable)");
            foreach (var d in disks)
            {
                outIds.Add("disk:" + d);
                // M4: a VHD/VHDX (bus type 14/15) is backed by a file that may sit on the carve surface.
                if (WindowsBusRefusal(StorageMediaProbe.BusTypeOf(d)) is { } busReason)
                    return new(true, $"could not prove --output is on a different device than the carve surface (PhysicalDrive{d}: {busReason})");
            }
        }
        return Evaluate(surfaceIds, outIds, false, surface, outGuid ?? final);
    }

    internal static bool WindowsBusIsVirtual(int? busType) => busType is 14 or 15;

    /// <summary>Why a disk's bus type cannot prove it is separate media; null when it can. Unknown (null), virtual (14/15) and Storage Spaces (16) all refuse.</summary>
    internal static string? WindowsBusRefusal(int? busType) => busType switch
    {
        null => "its bus type could not be read",
        14 or 15 => "it is a virtual disk whose backing file may be on the surface",
        16 => "it is a Storage Spaces disk whose number does not name the pool's member disks",
        _ => null,
    };

    /// <summary>Final, link-resolved path of an existing directory via a no-access handle (GetFinalPathNameByHandle); null off Windows or on any failure.</summary>
    internal static string? WindowsFinalPath(string directory)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            using var h = CreateFileW(directory, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);   // OPEN_EXISTING + FILE_FLAG_BACKUP_SEMANTICS (directories)
            if (h.IsInvalid) return null;
            var sb = new StringBuilder(1024);
            var n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
            return n == 0 || n >= sb.Capacity ? null : sb.ToString();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { return null; }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);
}
