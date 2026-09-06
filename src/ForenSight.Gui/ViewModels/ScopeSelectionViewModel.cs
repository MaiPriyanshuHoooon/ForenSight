using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;

namespace ForenSight.Gui.ViewModels;

/// <summary>One real mounted volume, from <see cref="DriveInfo.GetDrives"/> — never a
/// hardcoded path (CLAUDE.md "no hardcoded absolute paths").</summary>
public sealed partial class DriveItem : ObservableObject
{
    public required string RootPath { get; init; }
    public required string Label { get; init; }
    public required string SizeLabel { get; init; }

    /// <summary>Mount point, shown as muted secondary text under the friendly label so the
    /// operator can still see exactly which path will be scanned.</summary>
    public required string PathLabel { get; init; }

    /// <summary>False for OS-internal mounts (macOS <c>/System/Volumes/*</c>, Linux
    /// <c>/proc</c>, <c>/sys</c>, …). Hidden behind the "Show all mounted volumes" toggle
    /// rather than dropped outright — an operator who genuinely needs one can still reach it.</summary>
    public required bool IsPrimary { get; init; }

    /// <summary>True when the OS reports this drive as a rotating platter rather than solid state.
    /// ponytail: read from Linux's own /sys/block/&lt;dev&gt;/queue/rotational, which is a free file
    /// read. macOS and Windows expose the same fact only through a process spawn (diskutil) or WMI,
    /// which this screen has no business doing on load — there it stays false and the cost warning
    /// is phrased conditionally rather than guessing. Upgrade path: probe those two if an operator
    /// ever reports being surprised by an overnight scan.</summary>
    public bool IsSpinningDisk { get; init; }

    [ObservableProperty]
    private bool _isSelected;
}

/// <summary>Detected OS as a locked badge (read straight from Core's single detection point,
/// never re-implemented here) plus a volume checklist.</summary>
public sealed partial class ScopeSelectionViewModel : ViewModelBase
{
    /// <summary>The one place OS is detected (Core.HostOsDetector) — this VM only displays it,
    /// it never branches on OS to decide which MODULES run (the registry does that filtering).
    /// Volume *presentation* below is a different concern and does gate on the runtime OS, which
    /// is exactly the "runtime OS gating, never build-time assumptions" rule.</summary>
    public HostOs DetectedOs { get; } = HostOsDetector.Current;

    /// <summary>Every ready volume, primary-first. The view binds to <see cref="VisibleDrives"/>.</summary>
    public ObservableCollection<DriveItem> Drives { get; } = new();

    /// <summary>What the checklist actually renders: primary volumes only, unless the operator
    /// has expanded the full mount table.</summary>
    public IEnumerable<DriveItem> VisibleDrives => ShowAllVolumes ? Drives : Drives.Where(d => d.IsPrimary);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VisibleDrives), nameof(ShowAllVolumesLabel))]
    private bool _showAllVolumes;

    public string ShowAllVolumesLabel => ShowAllVolumes
        ? "Show only main disks"
        : $"Show all mounted volumes ({Drives.Count(d => !d.IsPrimary)} hidden)";

    /// <summary>Hidden-volume count is zero on a host where every mount is primary (typical
    /// Windows) — the toggle has nothing to reveal, so the view hides it entirely.</summary>
    public bool HasSecondaryVolumes => Drives.Any(d => !d.IsPrimary);

    [ObservableProperty]
    private bool _selectAll;

    public bool IsValid => Drives.Any(d => d.IsSelected);

    /// <summary>OS-internal mount prefixes, checked at RUNTIME against the detected host OS.
    /// These are OS constants (never user paths), so they are matched literally rather than
    /// resolved via SpecialFolder — there is no SpecialFolder for "/proc".</summary>
    private static bool IsSystemMount(string root, HostOs os) => os switch
    {
        HostOs.MacOS => root.StartsWith("/System/", StringComparison.Ordinal)
            || root is "/dev" or "/net" or "/home"
            || root.StartsWith("/private/var/vm", StringComparison.Ordinal),
        HostOs.Linux => root.StartsWith("/proc", StringComparison.Ordinal)
            || root.StartsWith("/sys", StringComparison.Ordinal)
            || root.StartsWith("/dev", StringComparison.Ordinal)
            || root.StartsWith("/run", StringComparison.Ordinal)
            || root.StartsWith("/snap", StringComparison.Ordinal)
            || root.StartsWith("/var/lib/", StringComparison.Ordinal)
            || root.StartsWith("/boot/efi", StringComparison.Ordinal),
        _ => false,
    };

    /// <summary>Friendly volume name. <see cref="DriveInfo.VolumeLabel"/> carries a real label on
    /// Windows ("Windows", "Data") but on Unix .NET simply echoes the mount point back, so there
    /// the last path segment is the closest honest name available without shelling out to
    /// diskutil/lsblk (a process spawn this screen has no business making).</summary>
    private static string FriendlyLabel(DriveInfo drive)
    {
        var root = drive.RootDirectory.FullName;
        var volumeLabel = SafeVolumeLabel(drive);

        if (!string.IsNullOrWhiteSpace(volumeLabel) && !string.Equals(volumeLabel, root, StringComparison.Ordinal))
            return OperatingSystem.IsWindows() ? $"{volumeLabel} ({root.TrimEnd('\\')})" : volumeLabel;

        if (root is "/")
            return "System volume";

        var segment = root.TrimEnd('/', '\\').Split('/', '\\').LastOrDefault();
        return string.IsNullOrEmpty(segment) ? root : segment;
    }

    /// <summary>VolumeLabel throws on some mounts (unreadable/permission-gated volumes) — a
    /// cosmetic label is never worth failing the whole screen over.</summary>
    private static string SafeVolumeLabel(DriveInfo drive)
    {
        try { return drive.VolumeLabel; }
        catch (Exception) { return ""; }
    }

    public ScopeSelectionViewModel()
    {
        var os = DetectedOs;
        var candidates = new List<(DriveInfo Drive, bool IsPrimary)>();

        foreach (var drive in DriveInfo.GetDrives())
        {
            // Not-ready drives (empty optical bay, disconnected network share) and zero-size
            // pseudo-filesystems are noise on every platform.
            bool ready;
            long size;
            try
            {
                ready = drive.IsReady;
                size = ready ? drive.TotalSize : 0;
            }
            catch (Exception)
            {
                continue;
            }
            if (!ready || size <= 0)
                continue;

            var isPrimary = drive.DriveType is DriveType.Fixed or DriveType.Removable
                && !IsSystemMount(drive.RootDirectory.FullName, os);
            candidates.Add((drive, isPrimary));
        }

        // Collapse mounts that are really the SAME underlying store. On macOS an APFS container
        // surfaces several mount points (the sealed system volume, the writable data volume, and
        // any firmlinked name under /Volumes) that all report the identical filesystem, total size
        // and free space — listing them as separate 228 GB entries reads as two disks totalling
        // 456 GB, which is wrong and invites scanning the same bytes twice. Identical
        // (format, total, free) is the container signature; the shortest mount point wins as the
        // canonical target and the rest drop to secondary, still reachable under "show all".
        var seenStores = new HashSet<(string Format, long Total, long Free)>();

        // Primary volumes first so the ones that matter are never below the fold, then shortest
        // mount point (so "/" beats "/Volumes/Foo" as the canonical entry for a shared container),
        // then alphabetical for a stable order across runs.
        var ordered = candidates
            .OrderByDescending(c => c.IsPrimary)
            .ThenBy(c => c.Drive.RootDirectory.FullName.Length)
            .ThenBy(c => c.Drive.RootDirectory.FullName, StringComparer.Ordinal)
            .ToList();

        for (int i = 0; i < ordered.Count; i++)
        {
            var (drive, isPrimary) = ordered[i];
            if (isPrimary)
            {
                (string Format, long Total, long Free)? signature;
                try { signature = (drive.DriveFormat, drive.TotalSize, drive.AvailableFreeSpace); }
                catch (Exception) { signature = null; }

                // An unreadable signature is not evidence of a duplicate — leave such a volume
                // primary rather than silently folding it into another one.
                if (signature is { } sig && !seenStores.Add(sig))
                    isPrimary = false;
            }
            ordered[i] = (drive, isPrimary);
        }

        foreach (var (drive, isPrimary) in ordered)
        {
            double gb = drive.TotalSize / 1024d / 1024d / 1024d;
            Drives.Add(new DriveItem
            {
                RootPath = drive.RootDirectory.FullName,
                Label = FriendlyLabel(drive),
                PathLabel = drive.RootDirectory.FullName,
                SizeLabel = $"{gb:0.#} GB · {drive.DriveType}",
                IsPrimary = isPrimary,
                IsSelected = isPrimary && drive.RootDirectory.FullName == Path.GetPathRoot(Environment.CurrentDirectory),
                IsSpinningDisk = ProbeSpinningDisk(drive),
            });
        }

        // On a host where nothing matched the primary rule (an unusual mount layout), fall back to
        // showing everything rather than an empty, un-advanceable screen.
        if (!Drives.Any(d => d.IsPrimary))
            ShowAllVolumes = true;

        RebuildHashRoots();

        foreach (var d in Drives)
            d.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName != nameof(DriveItem.IsSelected))
                    return;
                OnPropertyChanged(nameof(IsValid));
                RebuildHashRoots();
            };
    }

    /// <summary>Whether the OS says this drive rotates. Linux publishes it as a one-byte file per
    /// block device — "1" is a spinning platter — so this costs one read and no process spawn. On
    /// macOS and Windows the same fact needs diskutil or WMI, so we report false and phrase the
    /// warning conditionally rather than claiming to know.</summary>
    private static bool ProbeSpinningDisk(DriveInfo drive)
    {
        if (!OperatingSystem.IsLinux())
            return false;

        try
        {
            // The mount's backing device is not exposed by DriveInfo, so ask the simpler question:
            // does ANY block device on this host rotate? A false positive costs the operator one
            // extra warning; a false negative costs them a night.
            foreach (var block in Directory.GetDirectories("/sys/block"))
            {
                var rotational = Path.Combine(block, "queue", "rotational");
                if (File.Exists(rotational) && File.ReadAllText(rotational).Trim() == "1")
                    return true;
            }
        }
        catch (Exception)
        {
            // A drive we cannot classify is not a drive we may warn about incorrectly.
        }
        return false;
    }

    [RelayCommand]
    private void ToggleShowAllVolumes() => ShowAllVolumes = !ShowAllVolumes;

    /// <summary>Select-all applies to what the operator can actually SEE — silently arming a
    /// hidden system mount would be the opposite of the clean list this screen exists to give.</summary>
    [RelayCommand]
    private void ToggleSelectAll()
    {
        SelectAll = !SelectAll;
        foreach (var d in VisibleDrives)
            d.IsSelected = SelectAll;
        OnPropertyChanged(nameof(IsValid));
    }

    /// <summary>First selected drive's root — CollectionContext.TargetPath is a single string
    /// today (matching the CLI's single --target), so the path-walking modules take one root.
    /// The rest of the checklist is NOT discarded: it drives <see cref="SelectedHashRoots"/>, and
    /// the summary below states exactly what is and is not covered.</summary>
    public string? PrimaryTargetPath => Drives.FirstOrDefault(d => d.IsSelected)?.RootPath;

    // ---- folders the malware sweep may walk (--hash-scope) -------------------------------------

    /// <summary>Top-level folders of the selected volumes, offered so an operator can narrow the
    /// widened malware sweep. NONE ticked means the whole volume, which is the widest and slowest
    /// answer — ticking is how you make it cheaper, never how you make it more relevant.</summary>
    public ObservableCollection<HashRootItem> HashRoots { get; } = new();

    public bool HasHashRoots => HashRoots.Count > 0;

    /// <summary>What actually reaches <c>CollectionContext.HashScopeRoots</c>. Empty means every
    /// selected volume in full.</summary>
    public IReadOnlyList<string> SelectedHashRoots =>
        HashRoots.Where(r => r.IsSelected).Select(r => r.Path).ToList();

    /// <summary>The line under the folder list. It must always name what was left OUT: a scoped
    /// run's silence about a folder is silence, not a clean result, and an operator who reads it
    /// the other way will clear a machine that was never examined.</summary>
    public string HashScopeSummary
    {
        get
        {
            var chosen = SelectedHashRoots;
            if (chosen.Count == 0)
                return HasHashRoots
                    ? "Every folder on the selected volumes will be searched. This is the most complete option and the slowest."
                    : "Select a volume above to choose which folders the malware search covers.";

            var omitted = HashRoots.Where(r => !r.IsSelected).Select(r => r.Name).ToList();
            var covered = $"Malware search will cover {chosen.Count} folder{(chosen.Count == 1 ? "" : "s")}: " +
                          string.Join(", ", HashRoots.Where(r => r.IsSelected).Select(r => r.Name)) + ".";
            return omitted.Count == 0
                ? covered + " That is everything on this volume."
                : covered + $" {string.Join(", ", omitted)} will NOT be examined — this scan will say nothing about them, which is not the same as finding them clean.";
        }
    }

    /// <summary>Cost warning for the widened sweep, phrased from what we can actually determine
    /// about the drive rather than a guess.</summary>
    public string HashScopeCostWarning => Drives.Any(d => d.IsSelected && d.IsSpinningDisk)
        ? "One of the selected drives is a spinning disk. Searching every file on it will likely take 8 to 13 hours — a spinning disk has a physical arm that has to move for every file it reads. The same search on an SSD takes about 30 minutes per 800 GB."
        : "Searching every file takes roughly 30 minutes per 800 GB on an SSD. On a spinning disk the same work can take all night, because a physical arm has to move for every file read.";

    private void RebuildHashRoots()
    {
        HashRoots.Clear();
        foreach (var drive in Drives.Where(d => d.IsSelected))
        {
            foreach (var dir in TopLevelFolders(drive.RootPath))
            {
                var item = new HashRootItem { Path = dir, Name = Path.GetFileName(dir.TrimEnd('/', '\\')) is { Length: > 0 } n ? n : dir };
                item.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName == nameof(HashRootItem.IsSelected))
                        OnPropertyChanged(nameof(HashScopeSummary));
                };
                HashRoots.Add(item);
            }
        }
        OnPropertyChanged(nameof(HashRoots));
        OnPropertyChanged(nameof(HasHashRoots));
        OnPropertyChanged(nameof(HashScopeSummary));
        OnPropertyChanged(nameof(HashScopeCostWarning));
    }

    /// <summary>The folders a person would actually reason about, in the order they would think of
    /// them — user data first. Kernel pseudo-filesystems and volume re-entry points are left out
    /// because they are not files on the target; every stock system folder stays, deliberately,
    /// since that is where a planted binary blends in best.</summary>
    private static IEnumerable<string> TopLevelFolders(string root)
    {
        string[] dirs;
        try { dirs = Directory.GetDirectories(root); }
        catch (Exception) { return Array.Empty<string>(); }

        var preferred = new[] { "Users", "home", "Applications", "Library", "Program Files", "ProgramData", "opt", "usr", "etc", "var", "Windows", "System" };
        return dirs
            .Where(d => !IsSystemMount(d.TrimEnd('/', '\\'), HostOsDetector.Current))
            .Where(d => !Path.GetFileName(d).StartsWith('.'))
            .OrderBy(d => Array.IndexOf(preferred, Path.GetFileName(d)) is var i && i >= 0 ? i : int.MaxValue)
            .ThenBy(d => Path.GetFileName(d), StringComparer.OrdinalIgnoreCase)
            .Take(14)
            .ToList();
    }
}

/// <summary>One folder the malware sweep may be narrowed to.</summary>
public sealed partial class HashRootItem : ObservableObject
{
    public required string Path { get; init; }
    public required string Name { get; init; }

    [ObservableProperty]
    private bool _isSelected;
}
