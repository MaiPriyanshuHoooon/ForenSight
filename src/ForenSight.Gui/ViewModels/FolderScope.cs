using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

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

    /// <param name="title">The dropdown's heading.</param>
    /// <param name="what">What walks these folders, as the summary names it ("Malware search").</param>
    public FolderScope(string title, string what) => (Title, _what) = (title, what);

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
                   $"{string.Join(", ", omitted)} will NOT be examined — this scan will say nothing about them, which is not the same as finding them clean.";
        }
    }

    [RelayCommand]
    private void ToggleAll()
    {
        var turnOn = !AllSelected;
        foreach (var root in Roots)
            root.IsSelected = turnOn;
    }

    public void Rebuild(IEnumerable<string> folders)
    {
        Roots.Clear();
        foreach (var dir in folders)
        {
            var item = new HashRootItem { Path = dir, Name = Path.GetFileName(dir.TrimEnd('/', '\\')) is { Length: > 0 } n ? n : dir };
            item.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(HashRootItem.IsSelected))
                    Changed();
            };
            Roots.Add(item);
        }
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
}
