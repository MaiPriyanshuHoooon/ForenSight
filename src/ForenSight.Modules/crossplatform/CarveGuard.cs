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
            var output = ExistingAncestor(Path.GetFullPath(context.OutputDirectory));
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

    // ---- Linux ----------------------------------------------------------------------------------

    private static Result Linux(string surface, string output)
    {
        var mount = LinuxDeletedCollector.ResolveMount(output);
        return mount is null
            ? new Result(true, $"could not prove --output is on a different device than the carve surface (no mountinfo row holds '{output}')")
            : LinuxDecide(surface, mount.Value.Source, mount.Value.FsType, "/sys/class/block");
    }

    internal static Result LinuxDecide(string surfaceNode, string source, string fsType, string sysClassBlock)
    {
        if (fsType is "tmpfs" or "ramfs") return Evaluate(new HashSet<string>(), null, true, surfaceNode, $"{fsType} '{source}'");
        var surfaceName = NodeName(surfaceNode);
        if (!source.StartsWith("/dev/", StringComparison.Ordinal))
            return new(true, $"could not prove --output is on a different device than the carve surface ('{source}' [{fsType}] is not a local block device)");
        return Evaluate(new HashSet<string> { surfaceName }, Ancestry(NodeName(source), sysClassBlock), false, surfaceNode, $"{source} [{fsType}]");
    }

    private static string NodeName(string node) => (File.Exists(node) ? File.ResolveLinkTarget(node, true)?.Name : null) ?? Path.GetFileName(node);

    /// <summary>The device, its partition's parent disk, and (recursively) everything it is stacked on (LVM, dm-crypt, md).</summary>
    internal static HashSet<string> Ancestry(string name, string sysClassBlock)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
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

    // The surface equals the output's container, its volume, the container's physical store, or that store's whole disk.
    internal static Result MacDecide(string surfaceNode, string containerRawDevice, string? volumeDevice, string? physicalStore)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in new[] { MacNorm(containerRawDevice), volumeDevice, physicalStore })
        {
            if (string.IsNullOrEmpty(d)) continue;
            ids.Add(d);
            if (WholeDisk.Match(d) is { Success: true } m) ids.Add(m.Value);
        }
        return Evaluate(new HashSet<string> { MacNorm(surfaceNode) }, ids, false, surfaceNode, $"{volumeDevice ?? containerRawDevice} (container {MacNorm(containerRawDevice)}, store {physicalStore ?? "n/a"})");
    }

    // ---- Windows --------------------------------------------------------------------------------

    private static readonly Regex PhysicalDrive = new(@"^\\\\[.?]\\PhysicalDrive(\d+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static Result Windows(string surface, string output)
    {
        var surfaceIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (PhysicalDrive.Match(surface) is { Success: true } pd) surfaceIds.Add("disk:" + pd.Groups[1].Value);
        else
        {
            var letter = RawVolume.DriveLetter(surface.StartsWith(@"\\.\", StringComparison.Ordinal) ? surface[4..] : "");
            if (letter is not null)
            {
                surfaceIds.Add(letter + ":");
                if (WindowsVolumeIdentity.TryGetVolumeGuidPath($"{letter}:\\") is { } g) surfaceIds.Add(g.TrimEnd('\\'));
            }
            else surfaceIds.Add(surface.TrimEnd('\\'));
        }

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
        return WindowsDecide(surfaceIds, outIds, surface, outGuid ?? output);
    }

    internal static Result WindowsDecide(IReadOnlySet<string> surfaceIds, IReadOnlySet<string> outputIds, string surfaceLabel, string outputLabel)
        => Evaluate(surfaceIds, outputIds, false, surfaceLabel, outputLabel);
}
