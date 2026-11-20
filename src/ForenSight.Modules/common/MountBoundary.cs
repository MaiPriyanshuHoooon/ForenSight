using ForenSight.Core;
using ForenSight.Modules.Crossplatform;

namespace ForenSight.Modules.Common;

/// <summary>
/// Keeps a walk rooted at --target on the volume(s) the operator chose. The rule: a directory that is
/// itself a mount point is entered only when it is the target's own mount, or the target sits on the
/// host's system root ('/' or the macOS Data volume) and the mount is one of the host's own system volumes —
/// on macOS an APFS volume under /System/Volumes (Data, Preboot, VM...), on Linux a local disk or tmpfs
/// mount outside /media, /mnt and /run/media (a separate /home, /var or /boot partition is part of the
/// installed system). Everything else — /Volumes/*, removable media, disk images, network, FUSE,
/// overlay/squashfs, autofs, devfs — is a volume the operator did not select and is pruned whole.
/// Windows needs no table: a walk of C:\ cannot reach D:\, and mounted folders are reparse points the
/// walk already skips. Reads the kernel mount table only (getmntinfo / /proc/self/mountinfo); no child process.
/// </summary>
// Exempt fixed-path OS-kept reads (Trash, FSEvents, Spotlight, encryption state, USB history): see docs/gateways/file-category.md amendment 2026-11-13.
public sealed class MountBoundary
{
    private static readonly HashSet<string> LinuxForeignFsTypes = new(StringComparer.Ordinal)
    {
        "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs", "pstore", "debugfs", "tracefs",
        "configfs", "fusectl", "mqueue", "hugetlbfs", "bpf", "binfmt_misc", "autofs", "efivarfs", "rpc_pipefs",
        "nsfs", "squashfs", "overlay", "nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "virtiofs", "vboxsf",
        "iso9660", "udf", "ceph", "glusterfs", "afs",
    };

    private const string MacData = "/System/Volumes/Data";

    private static readonly string[] LinuxRemovableRoots = { "/media", "/mnt", "/run/media" };

    private readonly HostOs _os;
    private readonly string _targetMount;
    private readonly bool _targetIsSystem;
    private readonly string _target;
    private readonly char? _targetDrive;
    private readonly StringComparison _cmp;   // APFS and NTFS are case-insensitive by default; Linux filesystems are not
    private readonly Dictionary<string, string> _mounts;
    private readonly List<(string Mount, string FsType)> _skipped = new();
    private readonly List<(string Mount, string FsType)> _crossed = new();

    internal MountBoundary(string targetPath, HostOs os, IEnumerable<(string MountPoint, string FsType)> mounts)
    {
        _os = os;
        _cmp = os == HostOs.Linux ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        _mounts = new(os == HostOs.Linux ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase);
        if (os == HostOsDetector.Current)
            targetPath = Path.GetFullPath(targetPath);   // a relative --target must not slip past the boundary
        foreach (var (mp, fs) in mounts)
            if (mp.Length > 0)
                _mounts[mp.Length > 1 ? mp.TrimEnd('/') : mp] = fs;
        var target = targetPath.Length > 1 ? targetPath.TrimEnd('/') : targetPath;
        _targetMount = _mounts.Keys.Where(m => IsUnderOrEqual(target, m)).OrderByDescending(m => m.Length).FirstOrDefault() ?? target;
        _target = target;
        if (os == HostOs.Windows)
            _targetDrive = target.StartsWith(@"\\", StringComparison.Ordinal) || target.StartsWith("//", StringComparison.Ordinal) ? null   // UNC / \\?\ target: no drive letter is its volume
                : target.Length >= 2 && target[1] == ':' ? char.ToUpperInvariant(target[0]) : SystemDriveLetter();
        _targetIsSystem = _targetMount == "/" || (os == HostOs.MacOS && string.Equals(_targetMount, MacData, _cmp));
    }

    /// <summary>The mount point holding --target (the target itself when the mount table was unreadable).</summary>
    public string TargetMount => _targetMount;

    /// <summary>The live kernel mount table for this host (empty on Windows or when unreadable).</summary>
    public static MountBoundary For(string targetPath, HostOs os) => new(targetPath, os, os switch
    {
        HostOs.MacOS => MacDeletedCollector.ReadMountTable().Select(m => (m.MountPoint, m.Type)),
        HostOs.Linux => LinuxDeletedCollector.ParseMountinfoLines(ReadLinuxMountinfo()).Select(m => (m.MountPoint, m.FsType)),
        _ => Enumerable.Empty<(string, string)>(),
    });

    private static IEnumerable<string> ReadLinuxMountinfo()
    {
        try { return File.ReadAllLines("/proc/self/mountinfo"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Array.Empty<string>(); }
    }

    /// <summary>True when <paramref name="dir"/> is a mount point the walk must not enter; recorded either way.</summary>
    public bool ShouldSkip(string dir)
    {
        var d = dir.Length > 1 ? dir.TrimEnd('/') : dir;
        // macOS: /System/Volumes/Data/Volumes/exFAT is the same mount as /Volumes/exFAT, reached through the Data volume's own root.
        if (_os == HostOs.MacOS && d.StartsWith(MacData + "/", _cmp) && !_mounts.ContainsKey(d))
            d = d[MacData.Length..];
        if (string.Equals(d, _targetMount, _cmp) || !_mounts.TryGetValue(d, out var fs))
            return false;
        var allowed = _targetIsSystem && IsSystemVolume(d, fs);
        var list = allowed ? _crossed : _skipped;
        if (!list.Contains((d, fs)))
            list.Add((d, fs));
        return !allowed;
    }

    private static char? SystemDriveLetter()
    {
        var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
        return sys.Length >= 2 && sys[1] == ':' ? char.ToUpperInvariant(sys[0]) : null;
    }

    /// <summary>True when the --target sits on (or is) the volume rooted at <paramref name="root"/>; independent of the mount table, so it fails closed.</summary>
    public bool IsTargetVolume(string root)
    {
        if (_os == HostOs.Windows)
            return _targetDrive is { } t && root.Length >= 2 && root[1] == ':' && char.ToUpperInvariant(root[0]) == t;
        var r = root.Length > 1 ? root.TrimEnd('/') : root;
        return IsUnderOrEqual(_target, r) && r != "/" || r == "/" && _targetIsSystem;
    }

    /// <summary>
    /// True when a volume ROOT enumerated outside a directory walk (DriveInfo, /Volumes) is a drive the
    /// operator did not select and must not be read. The target's own volume is never foreign; on Windows any other
    /// drive letter is; on macOS/Linux a mount the walk rule prunes, or anything under the conventional
    /// removable prefixes, is (the prefix test keeps it closed when the mount table was unreadable). Recorded either way.
    /// </summary>
    public bool ShouldSkipVolume(string root)
    {
        if (IsTargetVolume(root))
            return false;
        var r = root.Length > 1 ? root.TrimEnd(_os == HostOs.Windows ? '\\' : '/') : root;
        if (_os == HostOs.Windows)
            return RecordSkip(r, "drive");
        var prefix = _os == HostOs.MacOS ? r.StartsWith("/Volumes/", _cmp) : LinuxRemovableRoots.Any(p => IsUnderOrEqual(r, p));
        if (ShouldSkip(r) || prefix)
            return RecordSkip(r, _mounts.GetValueOrDefault(r) ?? "not in mount table");
        return false;
    }

    private bool RecordSkip(string mount, string fs)
    {
        if (!_skipped.Contains((mount, fs)) && !_skipped.Any(x => x.Mount == mount))
            _skipped.Add((mount, fs));
        return true;
    }

    /// <summary>Keeps only the volume roots the operator selected; one footprint line names the rest.</summary>
    public static List<string> FilterVolumes(IEnumerable<string> roots, string targetPath, HostOs os, FootprintLog? footprint, string moduleId, string label,
        IEnumerable<(string MountPoint, string FsType)>? mounts = null)
    {
        var b = mounts is null ? For(targetPath, os) : new MountBoundary(targetPath, os, mounts);
        var kept = roots.Where(r => !b.ShouldSkipVolume(r)).ToList();
        if (footprint is not null)
            b.Disclose(footprint, moduleId, label, targetPath);
        return kept;
    }

    private bool IsSystemVolume(string mount, string fs) => _os switch
    {
        HostOs.MacOS => fs == "apfs" && mount.StartsWith("/System/Volumes/", _cmp),
        HostOs.Linux => !LinuxForeignFsTypes.Contains(fs) && !fs.StartsWith("fuse", StringComparison.Ordinal)
                        && !LinuxRemovableRoots.Any(r => IsUnderOrEqual(mount, r)),
        _ => false,
    };

    private bool IsUnderOrEqual(string path, string root) =>
        root == "/" ? path.StartsWith('/') : string.Equals(path, root, _cmp) || path.StartsWith(root + "/", _cmp);

    /// <summary>True when a FILE path sits on the operator's selected volume: on Windows its drive letter is the target's; elsewhere the mount
    /// holding it is the target's own, or a host system volume when the target is the system root. Fails closed under the removable prefixes.</summary>
    public bool ContainsPath(string path)
    {
        if (_os == HostOs.Windows)
            return IsTargetVolume(path);
        if (!path.StartsWith('/') || path.StartsWith("//", StringComparison.Ordinal))
            return false;
        var p = Path.TrimEndingDirectorySeparator(path);
        var viaData = _os == HostOs.MacOS && p.StartsWith(MacData + "/", _cmp);
        if (viaData)
            p = p[MacData.Length..];   // the Data volume's own view: /System/Volumes/Data/Volumes/X is /Volumes/X, the rest is firmlinked
        var mount = _mounts.Keys.Where(m => IsUnderOrEqual(p, m)).OrderByDescending(m => m.Length).FirstOrDefault();
        if (viaData && mount == "/")
            mount = MacData;
        if (mount is not null && string.Equals(mount, _targetMount, _cmp))
            return true;
        var removable = _os == HostOs.MacOS ? p.StartsWith("/Volumes/", _cmp) : LinuxRemovableRoots.Any(r => IsUnderOrEqual(p, r));
        if (removable && !(_target != "/" && IsUnderOrEqual(p, _target)))
            return false;   // removable prefixes stay closed when the mount table was unreadable
        if (mount is null)
            return _targetIsSystem || IsUnderOrEqual(p, _target);
        return _targetIsSystem && (mount == "/" || IsSystemVolume(mount, _mounts.GetValueOrDefault(mount) ?? ""));
    }

    /// <summary>The <see cref="ContainsPath"/> rule for one scan's --target, read once from the live mount table; the CLI and GUI inject it as a TargetVolumeRuleDelegate.</summary>
    public static Func<string, bool> PathRule(string targetPath, HostOs os) => For(targetPath, os).ContainsPath;

    /// <summary>One footprint line naming every mount pruned and every system mount entered, with counts.</summary>
    public void Disclose(FootprintLog footprint, string moduleId, string label, string targetPath)
    {
        if (_skipped.Count == 0 && _crossed.Count == 0)
            return;
        static string List(List<(string Mount, string FsType)> l) => string.Join(", ", l.Select(m => $"{m.Mount} ({m.FsType})"));
        footprint.Record(FootprintKind.Other, moduleId,
            $"{label}: stayed on the selected volume. Volume boundary for --target '{targetPath}' (on mount '{_targetMount}'): {_skipped.Count:N0} other volume{(_skipped.Count == 1 ? " was" : "s were")} not entered, since each is a different volume the operator did not select: " +
            $"{(_skipped.Count == 0 ? "none" : List(_skipped))}. Pruned whole — nothing under them was enumerated or opened; " +
            "point --target at one of them to scan it. " +
            $"{_crossed.Count:N0} mount point{(_crossed.Count == 1 ? "" : "s")} entered as part of the host's own system volume group: " +
            $"{(_crossed.Count == 0 ? "none" : List(_crossed))}." +
            (_os == HostOs.MacOS && _targetIsSystem
                ? " On macOS the user data on the Data volume (/Users, /private, /Library, /Applications, /opt, /usr/local) " +
                  "is reached through its firmlinks under '/', so it was walked as part of this target."
                : ""));
    }
}
