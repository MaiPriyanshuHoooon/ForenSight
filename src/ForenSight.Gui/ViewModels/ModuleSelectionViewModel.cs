using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using ForenSight.Core;

namespace ForenSight.Gui.ViewModels;

/// <summary>One module toggle (UI.md §9.3 — cyan = on). The list itself comes straight from
/// <see cref="ModuleRegistry.ForHost"/>; this VM never hardcodes an OS or license check —
/// that filtering already happened in the registry before this VM ever sees the list.</summary>
public sealed partial class ModuleToggleItem : ObservableObject
{
    public required ICollectorModule Module { get; init; }
    public string Id => Module.Id;
    public string DisplayName => Module.DisplayName;
    public string SupportedOsLabel => string.Join(" · ", Module.SupportedOs);

    [ObservableProperty]
    private bool _isEnabled;
}

public sealed partial class ModuleSelectionViewModel : ViewModelBase
{
    public ObservableCollection<ModuleToggleItem> Modules { get; } = new();

    /// <summary>Opt-in for §8 RAM capture (docs/gateways/ram-acquisition.md §6 Q6) — the GUI mirror
    /// of the CLI <c>--capture-ram</c> flag. OFF by default; NEVER part of the default fast pass.
    /// Loads a kernel driver/module on Windows/Linux (fully disclosed) and writes the image only to
    /// the output destination; macOS has no physical image (Apple Silicon) and collects logical
    /// volatile state instead.</summary>
    [ObservableProperty]
    private bool _captureRam;

    public bool IsValid => Modules.Any(m => m.IsEnabled);

    /// <summary>ForenSight.Core.ScanRunner runs exactly one module per scan (the CLI's
    /// --module is likewise single-valued) — so enabling one toggle turns the others off
    /// rather than implying a multi-module run this backend doesn't support yet.</summary>
    public ICollectorModule? SelectedModule => Modules.FirstOrDefault(m => m.IsEnabled)?.Module;

    public ModuleSelectionViewModel(ModuleRegistry registry)
    {
        foreach (var module in registry.ForHost())
        {
            var item = new ModuleToggleItem { Module = module };
            item.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName != nameof(ModuleToggleItem.IsEnabled))
                    return;
                if (item.IsEnabled)
                    foreach (var other in Modules)
                        if (!ReferenceEquals(other, item))
                            other.IsEnabled = false;
                OnPropertyChanged(nameof(IsValid));
                OnPropertyChanged(nameof(SelectedModule));
            };
            Modules.Add(item);
        }

        if (Modules.Count == 1)
            Modules[0].IsEnabled = true;
    }
}
