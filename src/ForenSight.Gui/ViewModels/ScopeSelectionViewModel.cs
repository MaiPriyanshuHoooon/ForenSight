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

    [ObservableProperty]
    private bool _isSelected;
}

/// <summary>UI.md §9.2 — detected OS as a locked cyan badge (read straight from Core's single
/// detection point, never re-implemented here) plus a drive/volume checklist.</summary>
public sealed partial class ScopeSelectionViewModel : ViewModelBase
{
    /// <summary>The one place OS is detected (Core.HostOsDetector) — this VM only displays it,
    /// it never branches on OS itself (registry does that filtering, per Planning.md §2.4/§5).</summary>
    public HostOs DetectedOs { get; } = HostOsDetector.Current;

    public ObservableCollection<DriveItem> Drives { get; } = new();

    [ObservableProperty]
    private bool _selectAll;

    /// <summary>The report output folder — the ONLY path the scan ever writes to
    /// (Planning.md §3). Defaults under the user's Desktop via SpecialFolder, never a
    /// hardcoded absolute path; the operator can browse to change it (view code-behind).</summary>
    [ObservableProperty]
    private string _outputDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "ForenSight-Reports");

    public bool IsValid => Drives.Any(d => d.IsSelected) && !string.IsNullOrWhiteSpace(OutputDirectory);

    public ScopeSelectionViewModel()
    {
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady))
        {
            double gb = drive.TotalSize / 1024d / 1024d / 1024d;
            Drives.Add(new DriveItem
            {
                RootPath = drive.RootDirectory.FullName,
                Label = string.IsNullOrWhiteSpace(drive.VolumeLabel) ? drive.RootDirectory.FullName : $"{drive.VolumeLabel} ({drive.RootDirectory.FullName})",
                SizeLabel = $"{gb:0.#} GB · {drive.DriveType}",
                IsSelected = drive.RootDirectory.FullName == Path.GetPathRoot(Environment.CurrentDirectory),
            });
        }

        foreach (var d in Drives)
            d.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(DriveItem.IsSelected))
                    OnPropertyChanged(nameof(IsValid));
            };
    }

    partial void OnOutputDirectoryChanged(string value) => OnPropertyChanged(nameof(IsValid));

    [RelayCommand]
    private void ToggleSelectAll()
    {
        SelectAll = !SelectAll;
        foreach (var d in Drives)
            d.IsSelected = SelectAll;
        OnPropertyChanged(nameof(IsValid));
    }

    /// <summary>First selected drive's root — CollectionContext.TargetPath is a single string
    /// today (matching the CLI's single --target), so a multi-drive checklist collapses to
    /// "primary target" rather than pretending multi-volume scanning already exists.</summary>
    public string? PrimaryTargetPath => Drives.FirstOrDefault(d => d.IsSelected)?.RootPath;
}
