using System.Text.RegularExpressions;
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
        return mount is null
            ? new Result(true, $"could not prove --output is on a different device than the carve surface (no mountinfo row holds '{output}')")
            : LinuxDecide(surface, mount.Value.Source, mount.Value.FsType, mount.Value.MajMin, "/sys");
    }

    /// <param name="majMin">mountinfo's major:minor of the output's filesystem; /sys/dev/block/MAJ:MIN names the real device even for /dev/root.</param>
    /// <param name="sysRoot">"/sys" on a host; a fake tree in tests.</param>
    internal static Result LinuxDecide(string surfaceNode, string source, string fsType, string majMin, string sysRoot)
    {
        if (fsType is "tmpfs" or "ramfs") return Evaluate(new HashSet<string>(), null, true, surfaceNode, $"{fsType} '{source}'");
        var surfaceName = NodeName(surfaceNode);
        var classBlock = Path.Combine(sysRoot, "class", "block");
        var name = NameFromMajMin(sysRoot, majMin)
                   ?? (source.StartsWith("/dev/", StringComparison.Ordinal) && Directory.Exists(Path.Combine(classBlock, NodeName(source))) ? NodeName(source) : null);
        if (name is null)   // FAIL CLOSED: no sysfs entry means the device cannot be tied to the surface
            return new(true, $"could not prove --output is on a different device than the carve surface ('{source}' [{fsType}, {majMin}] has no entry in sysfs)");
        return Evaluate(new HashSet<string> { surfaceName }, Ancestry(name, classBlock), false, surfaceNode, $"{source} [{fsType}] ({name})");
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

    /// <summary>The device, its partition's parent disk, and (recursively) everything it is stacked on (LVM, dm-crypt, md).
    /// Empty when the device has no sysfs entry, which the caller treats as "cannot prove".</summary>
    internal static HashSet<string> Ancestry(string name, string sysClassBlock)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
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
        }
        return seen;
    }

    // ---- macOS ----------------------------------------------------------------------------------

    private static async Task<Result> MacAsync(string moduleId, CollectionContext context, string surface, string output, CancellationToken ct)
    {
        var r = await MacDeletedCollector.ResolvePathAsync(moduleId, context, output, ct);
        return r is null
            ? new Result(true, $"could not prove --output is on a different device than the carve surface (no volume resolved for '{output}')")
            : MacDecide(surface, r.Value.RawDevice, r.Value.VolumeDevice, r.Value.PhysicalStore);
    }

    private static readonly Regex WholeDisk = new(@"^disk\d+", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    internal static string MacNorm(string node)
    {
        var n = node.StartsWith("/dev/", StringComparison.Ordinal) ? node["/dev/".Length..] : node;
        return n.StartsWith("rdisk", StringComparison.Ordinal) ? n[1..] : n;
    }

    // The surface equals the output's container, its volume, the container's physical store, or that store's whole disk;
    // a surface APFS volume (diskNsM) is also widened to its container diskN, which is what the output volume lives in.
    internal static Result MacDecide(string surfaceNode, string containerRawDevice, string? volumeDevice, string? physicalStore)
    {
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

        var outGuid = WindowsVolumeIdentity.TryGetVolumeGuidPath(output)?.TrimEnd('\\');
        var outIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (outGuid is not null)
        {
            outIds.Add(outGuid);
            if (RawVolume.DriveLetter(output) is { } l) outIds.Add(l + ":");
            var disks = StorageMediaProbe.DiskNumbersOf(outGuid);
            if (disks is null) return new(true, $"could not prove --output is on a different device than the carve surface (disk extents of {outGuid} unreadable)");
            foreach (var d in disks) outIds.Add("disk:" + d);
        }
        return Evaluate(surfaceIds, outIds, false, surface, outGuid ?? output);
    }
}
