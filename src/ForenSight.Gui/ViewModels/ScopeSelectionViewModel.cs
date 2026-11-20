using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Modules.Mobile;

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
    /// <summary>The Case step's template list, shown here as the depth presets (set once by the shell).</summary>
    public TemplateSelectorViewModel? Presets { get; set; }

    public string MachineName { get; } = Environment.MachineName;

    public HostOs DetectedOs { get; } = HostOsDetector.Current;
    public string DetectedOsName => ForenSight.Gui.Models.OsNames.Display(DetectedOs);

    /// <summary>Set by the shell from the Template step, same as the Modules step's own SetLabMode.</summary>
    [ObservableProperty]
    private bool _isLabMode;

    /// <summary>Every ready volume, primary-first. The view binds to <see cref="VisibleDrives"/>.</summary>
    public ObservableCollection<DriveItem> Drives { get; } = new();

    /// <summary>What the checklist actually renders: primary volumes only, unless the operator
    /// has expanded the full mount table.</summary>
    public IEnumerable<DriveItem> VisibleDrives => ShowAllVolumes ? Drives : Drives.Where(d => d.IsPrimary);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VisibleDrives), nameof(ShowAllVolumesLabel))]
    private bool _showAllVolumes;

    public string ShowAllVolumesLabel => ShowAllVolumes
        ? "Show Main Disks Only"
        : $"Show All Mounted Volumes ({Drives.Count(d => !d.IsPrimary)} hidden)";

    /// <summary>Hidden-volume count is zero on a host where every mount is primary (typical
    /// Windows) — the toggle has nothing to reveal, so the view hides it entirely.</summary>
    public bool HasSecondaryVolumes => Drives.Any(d => !d.IsPrimary);

    [ObservableProperty]
    private bool _selectAll;

    public bool IsValid => IsPhone ? SelectedPhone is { Ready: true } : Drives.Any(d => d.IsSelected);

    // ---- Evidence source: this computer, or a phone on the USB cable (Gateways #26/#27) ----------

    /// <summary>True when the operator is examining a connected phone rather than this computer.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsValid), nameof(IsComputer), nameof(Subtitle))]
    private bool _isPhone;

    public bool IsComputer => !IsPhone;

    public string Subtitle => IsPhone
        ? "Phones are read over the USB cable. Nothing else on this computer changes."
        : "Operating system detected automatically. Select the disks to scan.";

    /// <summary>Phones on the USB bus, from the same discovery `triage devices` uses.</summary>
    public ObservableCollection<PhoneItem> Phones { get; } = new();

    [ObservableProperty]
    private bool _isRefreshingPhones;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDiscoveryNote))]
    private string _discoveryNote = "";

    public bool HasDiscoveryNote => DiscoveryNote.Length > 0;

    public string PhonesHeading => $"Connected Phones · {Phones.Count} Found";

    public PhoneItem? SelectedPhone => Phones.FirstOrDefault(p => p.IsSelected);

    public bool SelectedIsIphone => SelectedPhone?.Device.Target.Kind == TargetKind.IosDevice;

    /// <summary>The steps to get an Android phone ready, each checked live against what discovery sees.</summary>
    public IReadOnlyList<SetupStep> AndroidSteps
    {
        get
        {
            var p = PhoneOf(TargetKind.AndroidDevice);
            return new SetupStep[]
            {
                new("Turn on USB debugging (Settings › Developer options) and connect the data cable.", p is not null),
                new("Unlock the phone, select \"Always allow from this computer\" and tap Allow.", p?.Ready == true),
            };
        }
    }

    /// <summary>The iPhone steps. "Unlocked" turns green only on proof: trusted, or showing the Trust prompt (which needs an unlocked phone).</summary>
    public IReadOnlyList<SetupStep> IphoneSteps
    {
        get
        {
            var p = PhoneOf(TargetKind.IosDevice);
            return new SetupStep[]
            {
                new("Connect the iPhone with a data cable.", p is not null),
                new("Unlock the iPhone.", p is { Ready: true } || p?.Device.State == "Waiting for \"Trust\""),
                new("Tap \"Trust\" on the iPhone and enter the passcode.", p?.Ready == true),
            };
        }
    }

    public bool ShowAndroidSteps => Phones.Count == 0 || Phones.Any(p => p.Device.Target.Kind == TargetKind.AndroidDevice);
    public bool ShowIphoneSteps => Phones.Count == 0 || Phones.Any(p => p.Device.Target.Kind == TargetKind.IosDevice);

    /// <summary>The kept name for the old checklist: every step's text, for callers that only read the words.</summary>
    public IReadOnlyList<string> Checklist => (SelectedIsIphone ? IphoneSteps : AndroidSteps).Select(s => s.Text).ToList();

    private PhoneItem? PhoneOf(TargetKind kind) =>
        SelectedPhone?.Device.Target.Kind == kind ? SelectedPhone : Phones.FirstOrDefault(p => p.Device.Target.Kind == kind);

    /// <summary>What the scan changes on the phone — disclosed here before it happens and in the report after.</summary>
    public IReadOnlyList<string> PhoneChanges => SelectedIsIphone
        ? new[]
        {
            "Pairs this computer with the iPhone. The \"Trust\" record stays on the phone.",
            "If the iPhone has no backup password, a temporary one is set for the backup, saved in the case folder and then removed.",
            "Crash reports are copied and not deleted from the phone.",
        }
        : new[]
        {
            "Installs the ForenSight Collector app and removes it when the scan ends. App files and permission records are written to the phone, and the phone keeps a log of both.",
            "The USB debugging key of this computer stays saved on the phone.",
            "Collected data is not written to the phone. It is sent directly to the case folder.",
        };

    /// <summary>The iPhone owner's EXISTING backup password, only when the phone already has one. Memory only.</summary>
    [ObservableProperty]
    private string _iosBackupPassword = "";

    [RelayCommand]
    private void ChooseComputer() => IsPhone = false;

    [RelayCommand]
    private async Task ChoosePhoneAsync()
    {
        IsPhone = true;
        if (Phones.Count == 0)
            await RefreshPhonesAsync();
    }

    /// <summary>Lists phones (adb devices / idevice_id). Read-only toward the phone; never starts a pairing.</summary>
    [RelayCommand]
    private async Task RefreshPhonesAsync()
    {
        if (IsRefreshingPhones)
            return;
        IsRefreshingPhones = true;
        try { await DiscoverAsync(); }
        finally { IsRefreshingPhones = false; }
    }

    private Task? _discovery;
    private bool _adbLeftRunning;
    private CancellationTokenSource? _poll;
    internal static TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(2.5);

    /// <summary>Re-runs discovery every couple of seconds while the Scope step is on screen, so the steps turn green without a Refresh.</summary>
    public void StartPolling()
    {
        if (_poll is not null)
            return;
        _poll = new CancellationTokenSource();
        _ = PollAsync(_poll.Token);
    }

    /// <summary>Stops the live poll (the Scope step left the screen) and any adb server it left up for an Allow prompt.</summary>
    public void StopPolling()
    {
        _poll?.Cancel();
        _poll = null;
        if (_adbLeftRunning)
        {
            _adbLeftRunning = false;
            _ = DeviceDiscovery.StopAdbServerAsync(SidecarBase.Resolve(SidecarPath), new FootprintLog());
        }
    }

    private async Task PollAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (IsPhone)
                    await DiscoverAsync(ct);
                await Task.Delay(PollInterval, ct);
            }
        }
        catch (OperationCanceledException) { /* the step left the screen */ }
    }

    // A Refresh during a poll joins the run in flight rather than starting a second adb.
    private Task DiscoverAsync(CancellationToken ct = default) =>
        _discovery is { IsCompleted: false } running ? running : _discovery = DiscoverOnceAsync(ct);

    private async Task DiscoverOnceAsync(CancellationToken ct)
    {
        try
        {
            var previous = SelectedPhone?.Device.Target;
            var footprint = new FootprintLog();
            var result = await Task.Run(() => DeviceDiscovery.ListAsync(SidecarBase.Resolve(SidecarPath), footprint, ct, keepAdbWhileApproving: true), ct);
            if (ct.IsCancellationRequested)
            {
                if (result.AdbServerLeftRunning)
                    await DeviceDiscovery.StopAdbServerAsync(SidecarBase.Resolve(SidecarPath), footprint);
                return;
            }
            _adbLeftRunning = result.AdbServerLeftRunning;
            DiscoveryFootprint = footprint.Snapshot();
            DiscoveryNote = result.Devices.Count == 0 && result.Notes.Count == 0
                ? "No phone found. Complete the steps below. The list updates automatically."
                : string.Join("\n", result.Notes);
            // Same phones in the same state: leave the cards alone so a poll never flickers the selection.
            if (result.Devices.SequenceEqual(Phones.Select(p => p.Device)))
                return;
            Phones.Clear();
            foreach (var device in result.Devices)
            {
                var item = new PhoneItem(device);
                item.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName != nameof(PhoneItem.IsSelected))
                        return;
                    if (item.IsSelected)
                        foreach (var other in Phones.Where(p => p != item))
                            other.IsSelected = false;
                    OnPhoneSelectionChanged();
                };
                Phones.Add(item);
            }
            // Keep the operator's choice across a refresh; otherwise pre-select the only ready phone.
            var keep = Phones.FirstOrDefault(p => p.Device.Target == previous) ?? (Phones.Count(p => p.Ready) == 1 ? Phones.First(p => p.Ready) : null);
            if (keep is not null)
                keep.IsSelected = true;
        }
        catch (OperationCanceledException) { /* the step left the screen */ }
        catch (Exception ex)
        {
            DiscoveryNote = $"Unable to detect phones. {ex.Message}";
        }
        finally
        {
            OnPropertyChanged(nameof(PhonesHeading));
            OnPhoneSelectionChanged();
        }
    }

    /// <summary>What the last discovery did on this computer and the phones (every adb / idevice* spawn); carried into the scan's footprint.</summary>
    public IReadOnlyList<FootprintEntry> DiscoveryFootprint { get; private set; } = Array.Empty<FootprintEntry>();

    /// <summary>Set by the shell from Settings so discovery looks in the same sidecar the scan will use.</summary>
    public string? SidecarPath { get; set; }

    private void OnPhoneSelectionChanged()
    {
        OnPropertyChanged(nameof(SelectedPhone));
        OnPropertyChanged(nameof(SelectedIsIphone));
        OnPropertyChanged(nameof(Checklist));
        OnPropertyChanged(nameof(AndroidSteps));
        OnPropertyChanged(nameof(IphoneSteps));
        OnPropertyChanged(nameof(ShowAndroidSteps));
        OnPropertyChanged(nameof(ShowIphoneSteps));
        OnPropertyChanged(nameof(PhoneChanges));
        OnPropertyChanged(nameof(IsValid));
    }

    /// <summary>OS-internal mount prefixes, checked at RUNTIME against the detected host OS.
    /// These are OS constants (never user paths), so they are matched literally rather than
    /// resolved via SpecialFolder — there is no SpecialFolder for "/proc".</summary>
    internal static bool IsSystemMount(string root, HostOs os) => os switch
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

    // macOS mount flags from statfs(2): read-only, quarantined (a downloaded disk image) and nobrowse (hidden from Finder).
    private const uint MntRdOnly = 0x1, MntQuarantine = 0x400, MntDontBrowse = 0x00100000;

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "statfs", SetLastError = true)]
    private static extern int StatFs(string path, byte[] buf);

    /// <summary>The statfs f_flags of a mount (offset 64 in the 64-bit-inode struct), or null when it cannot be read.</summary>
    private static uint? MacMountFlags(string root)
    {
        try { var buf = new byte[2168]; return StatFs(root, buf) == 0 ? BitConverter.ToUInt32(buf, 64) : null; }
        catch (Exception) { return null; }
    }

    /// <summary>On macOS only "/" and real volumes under /Volumes are evidence targets; Finder-hidden mounts, quarantined disk images (an installer .dmg) and temp mounts elsewhere go behind "show all".</summary>
    internal static bool IsMacAuxiliaryMount(string root, uint? flags) =>
        root != "/" && (!root.StartsWith("/Volumes/", StringComparison.Ordinal)
            || flags is { } f && ((f & MntDontBrowse) != 0 || (f & MntRdOnly) != 0 && (f & MntQuarantine) != 0));

    /// <summary>The boot volume's own name ("Macintosh HD"): /Volumes holds a symlink to "/" under it.</summary>
    private static string? MacBootVolumeName()
    {
        try
        {
            return Directory.EnumerateFileSystemEntries("/Volumes")
                .FirstOrDefault(e => new FileInfo(e).LinkTarget is "/") is { } link ? Path.GetFileName(link) : null;
        }
        catch (Exception) { return null; }
    }

    /// <summary>Friendly volume name. <see cref="DriveInfo.VolumeLabel"/> carries a real label on
    /// Windows ("Windows", "Data") but on Unix .NET simply echoes the mount point back, so there
    /// the last path segment is the closest honest name available without shelling out to
    /// diskutil/lsblk (a process spawn this screen has no business making).</summary>
    /// <summary>The heading a folder list shows for the volume a folder sits on.</summary>
    public static string VolumeHeading(string root)
    {
        try { return $"{FriendlyLabel(new DriveInfo(root))}  ·  {root}"; }
        catch (Exception) { return root; }
    }

    private static string FriendlyLabel(DriveInfo drive)
    {
        var root = drive.RootDirectory.FullName;
        var volumeLabel = SafeVolumeLabel(drive);

        if (!string.IsNullOrWhiteSpace(volumeLabel) && !string.Equals(volumeLabel, root, StringComparison.Ordinal))
            return OperatingSystem.IsWindows() ? $"{volumeLabel} ({root.TrimEnd('\\')})" : volumeLabel;

        if (root is "/")
            return (OperatingSystem.IsMacOS() ? MacBootVolumeName() : null) ?? "System Volume";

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

            var root = drive.RootDirectory.FullName;
            var isPrimary = drive.DriveType is DriveType.Fixed or DriveType.Removable
                && !IsSystemMount(root, os)
                && !(os == HostOs.MacOS && IsMacAuxiliaryMount(root, OperatingSystem.IsMacOS() ? MacMountFlags(root) : null));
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

        // The default target is the machine's OWN system drive. It used to be the current directory's
        // drive, which is the ForenSight drive itself when the tool is launched from it — so the tool's
        // own medium was pre-selected as the evidence to scan.
        var systemRoot = OperatingSystem.IsWindows() ? Path.GetPathRoot(Environment.SystemDirectory) : "/";
        var toolRoot = ordered.Select(o => o.Drive.RootDirectory.FullName)
            .Where(r => AppContext.BaseDirectory.StartsWith(r, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(r => r.Length).FirstOrDefault();
        foreach (var (drive, isPrimary) in ordered)
        {
            double gb = drive.TotalSize / 1024d / 1024d / 1024d;
            var root = drive.RootDirectory.FullName;
            var isToolDrive = root == toolRoot && root != systemRoot;
            Drives.Add(new DriveItem
            {
                RootPath = root,
                Label = isToolDrive ? $"{FriendlyLabel(drive)} — ForenSight drive (the tool runs from here)" : FriendlyLabel(drive),
                PathLabel = root,
                SizeLabel = $"{gb:0.#} GB · {drive.DriveType}",
                IsPrimary = isPrimary,
                IsSelected = isPrimary && string.Equals(root, systemRoot, StringComparison.OrdinalIgnoreCase),
            });
        }

        // On a host where nothing matched the primary rule (an unusual mount layout), fall back to
        // showing everything rather than an empty, un-advanceable screen.
        if (!Drives.Any(d => d.IsPrimary))
            ShowAllVolumes = true;


        foreach (var d in Drives)
            d.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName != nameof(DriveItem.IsSelected))
                    return;
                OnPropertyChanged(nameof(IsValid));
                    };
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

    /// <summary>The roots of every ticked volume — what the Modules step offers folder choices from.</summary>
    public IReadOnlyList<string> SelectedRoots => Drives.Where(d => d.IsSelected).Select(d => d.RootPath).ToList();
}

/// <summary>One phone on the USB bus, as the Scope step lists it (mockup-gui-scope.png).</summary>
public sealed partial class PhoneItem(ConnectedDevice device) : ObservableObject
{
    public ConnectedDevice Device { get; } = device;
    public string Title => Device.Model ?? (Device.Target.Kind == TargetKind.IosDevice ? "iPhone" : "Android phone");
    public string Detail => string.Join(" · ", new[]
    {
        Device.OsVersion,
        (Device.Target.Kind == TargetKind.IosDevice ? "UDID " : "serial ") + Device.Target.Identifier,
        "USB",
    }.Where(s => !string.IsNullOrEmpty(s)));
    public string Glyph => Device.Target.Kind == TargetKind.IosDevice ? "" : "🤖";
    public bool Ready => Device.Ready;
    public string StatusText => Device.Ready ? "● " + Device.State : Device.Action ?? Device.State;

    [ObservableProperty]
    private bool _isSelected;
}

/// <summary>One phone-setup step on the Scope screen: red radar pulse until discovery sees it done, then green.</summary>
public sealed record SetupStep(string Text, bool Done);

/// <summary>One folder a folder-walking module may be narrowed to.</summary>
public sealed partial class HashRootItem : ObservableObject
{
    public required string Path { get; init; }
    public required string Name { get; init; }

    /// <summary>The selected volume this folder was listed under, so a list spanning drives says which drive each row is.</summary>
    public string Volume { get; init; } = "";

    [ObservableProperty]
    private bool _isSelected;
}
