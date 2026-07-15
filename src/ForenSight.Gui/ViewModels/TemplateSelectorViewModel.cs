using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ForenSight.Gui.ViewModels;

/// <summary>One selectable scan-template card (UI.md §9.1). Backed by the real
/// <c>CollectionContext.LabMode</c> flag already in ForenSight.Core — no invented backend
/// concept of a "template engine" exists yet, so the two templates map 1:1 onto the one
/// axis Core actually exposes (Live Triage vs Lab Mode).</summary>
public sealed partial class ScanTemplateOption : ObservableObject
{
    public required string Title { get; init; }
    public required string Description { get; init; }
    public required bool LabMode { get; init; }

    [ObservableProperty]
    private bool _isSelected;
}

public sealed partial class TemplateSelectorViewModel : ViewModelBase
{
    public IReadOnlyList<ScanTemplateOption> Templates { get; } = new List<ScanTemplateOption>
    {
        new()
        {
            Title = "Live Triage",
            Description = "Fast on-scene sweep — hash calc, metadata, and high-value directories only. Recommended for use in the field.",
            LabMode = false,
            IsSelected = true,
        },
        new()
        {
            Title = "Lab Mode",
            Description = "Deep analysis for back-at-HQ processing — unlocks OCR, document parsing, and deep indexing. Slower; not for on-scene use.",
            LabMode = true,
        },
    };

    [ObservableProperty]
    private ScanTemplateOption _selected;

    public TemplateSelectorViewModel()
    {
        _selected = Templates[0];
    }

    [RelayCommand]
    public void Select(ScanTemplateOption option)
    {
        foreach (var t in Templates)
            t.IsSelected = ReferenceEquals(t, option);
        Selected = option;
    }

    public bool IsValid => Selected is not null;
}
