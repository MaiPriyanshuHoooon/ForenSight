using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;

namespace ForenSight.Gui.ViewModels;

/// <summary>
/// A tick-list of folders one folder-walking module may be narrowed to (malware sweep, Document Text).
/// NONE ticked means the whole selected volume — the widest, slowest answer; ticking only ever buys
/// time back. The summary always names what was left OUT, because a scoped run's silence about a
/// folder is silence, not a clean result.
/// </summary>
public sealed partial class FolderScope : ObservableObject
{
    private readonly string _what;
    private readonly string _omitted;

    /// <param name="title">The dropdown's heading.</param>
    /// <param name="what">What walks these folders, as the summary names it ("Malware search").</param>
    /// <param name="omitted">What happens to the folders left out — "not examined" for a scope, "not
    /// reported" for a reporting filter; the two are different claims and must not be conflated.</param>
    public FolderScope(string title, string what,
        string omitted = "will NOT be examined — this scan will say nothing about them, which is not the same as finding them clean")
        => (Title, _what, _omitted) = (title, what, omitted);

    public string Title { get; }

    public ObservableCollection<HashRootItem> Roots { get; } = new();

    public bool HasRoots => Roots.Count > 0;

    /// <summary>Collapsed by default so the scope screen stays clean.</summary>
    [ObservableProperty] private bool _isExpanded;

    public IReadOnlyList<string> Selected => Roots.Where(r => r.IsSelected).Select(r => r.Path).ToList();

    public bool AllSelected => HasRoots && Roots.All(r => r.IsSelected);

    public string SelectAllLabel => AllSelected ? "Clear all" : "Select all";

    /// <summary>The collapsed header's one-line state, so the choice is visible without expanding.</summary>
    public string Headline => Selected.Count is var n && (n == 0 || n == Roots.Count) ? "All folders" : $"{n} of {Roots.Count} folders";

    public string Summary
    {
        get
        {
            var chosen = Roots.Where(r => r.IsSelected).Select(r => r.Name).ToList();
            var omitted = Roots.Where(r => !r.IsSelected).Select(r => r.Name).ToList();
            if (!HasRoots)
                return $"Select a volume above to choose which folders the {_what.ToLowerInvariant()} covers.";
            if (chosen.Count == 0 || omitted.Count == 0)
                return "Every folder on the selected volumes will be searched. This is the most complete option and the slowest.";
            return $"{_what} will cover {chosen.Count} folder{(chosen.Count == 1 ? "" : "s")}: {string.Join(", ", chosen)}. " +
                   $"{string.Join(", ", omitted)} {_omitted}.";
        }
    }

    [RelayCommand]
    private void ToggleAll()
    {
        var turnOn = !AllSelected;
        foreach (var root in Roots)
            root.IsSelected = turnOn;
    }

    /// <summary>The folders grouped under the volume they sit on, each group headed by that drive.</summary>
    public IReadOnlyList<FolderGroup> Groups { get; private set; } = Array.Empty<FolderGroup>();

    public void Rebuild(IEnumerable<string> folders) =>
        Rebuild(folders.Select(d => (d, Path.GetFileName(d.TrimEnd('/', '\\')) is { Length: > 0 } n ? n : d, Path.GetPathRoot(d) ?? d, false)));

    /// <param name="folders">Each folder, the selected volume it was listed under, and whether it is
    /// pre-ticked as one of the places this module's evidence most often lives.</param>
    public void Rebuild(IEnumerable<(string Path, string Name, string Volume, bool Ticked)> folders)
    {
        Roots.Clear();
        foreach (var (dir, name, volume, ticked) in folders)
        {
            var item = new HashRootItem { Path = dir, Name = name, Volume = volume, IsSelected = ticked };
            item.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(HashRootItem.IsSelected))
                    Changed();
            };
            Roots.Add(item);
        }
        Groups = Roots.GroupBy(r => r.Volume)
            .Select(g => new FolderGroup(ScopeSelectionViewModel.VolumeHeading(g.Key), g.ToList()))
            .ToList();
        OnPropertyChanged(nameof(Groups));
        OnPropertyChanged(nameof(HasRoots));
        Changed();
    }

    private void Changed()
    {
        OnPropertyChanged(nameof(Summary));
        OnPropertyChanged(nameof(Headline));
        OnPropertyChanged(nameof(Selected));
        OnPropertyChanged(nameof(AllSelected));
        OnPropertyChanged(nameof(SelectAllLabel));
    }

    // ---- the folders offered ----------------------------------------------------------------------

    /// <summary>Each user's Desktop, Documents, Downloads and Pictures under a volume root — where people
    /// keep documents — named "alice › Desktop" so two users' folders are told apart.</summary>
    public static IEnumerable<(string Path, string Name)> UserFolders(string root)
    {
        var parent = Path.Combine(root, OperatingSystem.IsLinux() ? "home" : "Users");
        string[] homes;
        try { homes = Directory.GetDirectories(parent); }
        catch (Exception) { yield break; }

        var skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Shared", "Public", "Default", "Default User", "All Users", "Guest" };
        foreach (var home in homes.Order(StringComparer.OrdinalIgnoreCase))
        {
            var user = Path.GetFileName(home);
            if (skip.Contains(user) || user.StartsWith('.'))
                continue;
            foreach (var sub in new[] { "Desktop", "Documents", "Downloads", "Pictures" })
                if (Directory.Exists(Path.Combine(home, sub)))
                    yield return (Path.Combine(home, sub), $"{user} › {sub}");
        }
    }

    /// <summary>The top-level folders a person would reason about, user data first. Kernel
    /// pseudo-filesystems and volume re-entry points are left out because they are not files on the
    /// target; stock system folders stay, deliberately, since a planted binary blends in best there.</summary>
    public static IEnumerable<string> TopLevelFolders(string root)
    {
        string[] dirs;
        try { dirs = Directory.GetDirectories(root); }
        catch (Exception) { return Array.Empty<string>(); }

        var preferred = new[] { "Users", "home", "Applications", "Library", "Program Files", "ProgramData", "opt", "usr", "etc", "var", "Windows", "System" };
        return dirs
            .Where(d => !ScopeSelectionViewModel.IsSystemMount(d.TrimEnd('/', '\\'), HostOsDetector.Current))
            .Where(d => !Path.GetFileName(d).StartsWith('.'))
            .OrderBy(d => Array.IndexOf(preferred, Path.GetFileName(d)) is var i && i >= 0 ? i : int.MaxValue)
            .ThenBy(d => Path.GetFileName(d), StringComparer.OrdinalIgnoreCase)
            .Take(14)
            .ToList();
    }
}

/// <summary>One drive's folders in a <see cref="FolderScope"/>, under a heading naming that drive.</summary>
public sealed record FolderGroup(string Heading, IReadOnlyList<HashRootItem> Items);
