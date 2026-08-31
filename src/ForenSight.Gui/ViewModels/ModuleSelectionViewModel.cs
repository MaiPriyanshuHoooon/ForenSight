using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using ForenSight.Core;

using ForenSight.Gui.Models;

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

    /// <summary>Read straight off the module, never inferred from its id.</summary>
    public bool LabOnly => Module.LabOnly;

    [ObservableProperty]
    private bool _isEnabled;
}

public sealed partial class ModuleSelectionViewModel : ViewModelBase
{
    public ObservableCollection<ModuleToggleItem> Modules { get; } = new();

    // ---- Mode-grouped presentation -------------------------------------------------------------
    // In Lab Mode the list is split into two labelled sections with the LAB modules FIRST — the
    // operator chose Lab Mode, so the deep-analysis modules are what they came for; burying them
    // under the live-triage list made the mode switch look like it had done nothing. In Live
    // Triage the lab section is empty and hidden, so the screen is a single flat list as before.

    /// <summary>Lab-only modules. Empty (and hidden) outside Lab Mode — they collect nothing there.</summary>
    public IEnumerable<ModuleToggleItem> LabModules =>
        IsLabMode ? Modules.Where(m => m.LabOnly) : Enumerable.Empty<ModuleToggleItem>();

    /// <summary>Modules that run in either mode.</summary>
    public IEnumerable<ModuleToggleItem> LiveModules => Modules.Where(m => !m.LabOnly);

    /// <summary>Whether to render the two-section layout at all.</summary>
    public bool ShowLabSection => IsLabMode && Modules.Any(m => m.LabOnly);

    /// <summary>Heading for the always-present group. Reads as a plain list in Live Triage and as
    /// the second of two sections in Lab Mode.</summary>
    public string LiveSectionHeading => ShowLabSection ? "Live triage modules" : "Modules to run";

    private void RefreshGrouping()
    {
        OnPropertyChanged(nameof(LabModules));
        OnPropertyChanged(nameof(LiveModules));
        OnPropertyChanged(nameof(ShowLabSection));
        OnPropertyChanged(nameof(LiveSectionHeading));
        OnPropertyChanged(nameof(AllVisibleSelected));
        OnPropertyChanged(nameof(SelectAllLabel));
    }

    /// <summary>True when every module the operator can currently see is already on — drives the
    /// button's label so one control both selects and clears the list.</summary>
    public bool AllVisibleSelected => VisibleModules.Any() && VisibleModules.All(m => m.IsEnabled);

    public string SelectAllLabel => AllVisibleSelected ? "Clear all" : "Select all";

    /// <summary>Everything currently rendered — in Live Triage that excludes the lab modules, so
    /// "Select all" can never silently arm a module the operator cannot see.</summary>
    private IEnumerable<ModuleToggleItem> VisibleModules => LabModules.Concat(LiveModules);

    [CommunityToolkit.Mvvm.Input.RelayCommand]
    private void ToggleSelectAll()
    {
        var turnOn = !AllVisibleSelected;
        foreach (var m in VisibleModules)
            m.IsEnabled = turnOn;
        RefreshGrouping();
    }

    /// <summary>Opt-in for §8 RAM capture (docs/gateways/ram-acquisition.md §6 Q6) — the GUI mirror
    /// of the CLI <c>--capture-ram</c> flag. OFF by default; NEVER part of the default fast pass.
    /// Loads a kernel driver/module on Windows/Linux (fully disclosed) and writes the image only to
    /// the output destination; macOS has no physical image (Apple Silicon) and collects logical
    /// volatile state instead.</summary>
    [ObservableProperty]
    private bool _captureRam;

    /// <summary>What operator-supplied reference data actually resolved beside the program, shown on
    /// this screen so a stick missing its keyword lists or hash sets is caught BEFORE the scan
    /// rather than inferred afterwards from a report with no hits.</summary>
    public string SidecarSummary { get; } = SidecarStatus.Describe(AppContext.BaseDirectory);

    /// <summary>GUI mirror of <c>--recover-filevault-snapshots</c> (Gateway #11 amendment). Same
    /// posture as <see cref="CaptureRam"/> — not Lab-only.</summary>
    [ObservableProperty]
    private bool _recoverFileVaultSnapshots;

    /// <summary>GUI mirror of <c>--wifi-passwords</c>. Not Lab-only (same posture as
    /// <see cref="CaptureRam"/>): it decrypts a credential store, which is a disclosure decision
    /// rather than a heavy-analysis one. Network names, security type and connection times are
    /// collected without it; this adds the cleartext PSKs.</summary>
    [ObservableProperty]
    private bool _wifiPasswords;

    /// <summary>Opt-in Lab-mode flags mirroring the Gateway #18 template flag bag (§6.1) / the CLI's
    /// own opt-in flags. <c>activeNetworkSweep</c>/<c>screenshot</c>/<c>externalIp</c>/<c>reverseDns</c>
    /// remain deliberately excluded — a GUI scan emits nothing onto the network and takes no picture
    /// of the operator's screen. That reasoning only ever applied to flags that REACH OUT, but it had
    /// also been suppressing <c>hashAll</c>, which is local compute; it is a checkbox now.</summary>
    [ObservableProperty]
    private bool _contentExtraction;

    /// <summary>GUI mirror of <c>--hash-all</c>. Lab-only, matching the CLI contract: it lifts the
    /// 500MB per-file cap and hands the Downloads/Desktop/removable sweep to size-less known-bad
    /// sets, which is exactly the heavy work Live Triage exists to avoid.</summary>
    [ObservableProperty]
    private bool _hashAll;

    [ObservableProperty]
    private bool _carveUnallocated;

    [ObservableProperty]
    private bool _encryptionFileTriage;

    [ObservableProperty]
    private bool _bitlockerRecoveryKey;

    /// <summary>Set by <c>MainWindowViewModel</c> from <c>TemplateSelectorViewModel.IsLabMode</c> right
    /// before <see cref="ApplyTemplate"/> runs (mode-first flow — Live/Lab lives upstream on the
    /// Template step, not here). Gates the 4 Lab-only checkboxes' visibility in the view AND, via
    /// <see cref="SetLabMode"/>, their underlying values: flipping to Live zeroes all 4 so a value
    /// ticked while in Lab can never silently ride along into a Live-mode run just because its
    /// checkbox got hidden.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowIndexOptions), nameof(IsValid), nameof(IndexPassphraseError), nameof(HasIndexPassphraseError))]
    private bool _isLabMode;

    // ---- Saved search index -------------------------------------------------------------------
    // Without this the GUI's Search screen had nothing to open: only the CLI ever constructed a
    // content-index exporter, so a GUI scan wrote report.html/facts.json and no index at all. The
    // index is written into the SAME output folder, beside the report, so "open the index" means
    // browsing to the folder the operator already knows.

    /// <summary>Write a searchable index of extracted content next to the report. Only meaningful
    /// alongside <see cref="ContentExtraction"/> (an index of nothing is an empty index), and the
    /// core refuses to export it outside Lab Mode regardless of what is ticked here.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowIndexOptions), nameof(IsValid), nameof(IndexPassphraseError), nameof(HasIndexPassphraseError))]
    private bool _saveSearchIndex;

    /// <summary>Key source. Passphrase is the default: the resulting index opens on any machine,
    /// which is what an investigator handing a case to a colleague actually needs. Licence-bound
    /// ties the index to this USB licence — zero typing, but it will not open anywhere else.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowPassphraseBox), nameof(IsValid), nameof(IndexPassphraseError), nameof(HasIndexPassphraseError))]
    private bool _indexLicenceBound;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsValid), nameof(IndexPassphraseError), nameof(HasIndexPassphraseError))]
    private string _indexPassphrase = "";

    /// <summary>Index options only exist in Lab Mode, and only once content extraction is on —
    /// there is nothing to index otherwise.</summary>
    public bool ShowIndexOptions => IsLabMode && ContentExtraction;

    public bool ShowPassphraseBox => ShowIndexOptions && SaveSearchIndex && !IndexLicenceBound;

    /// <summary>Encryption of the index is not optional, so a chosen passphrase must be real. Eight
    /// characters is the floor the core's own key derivation is worth pairing with — anything
    /// shorter is a false sense of protection on a file holding extracted document text.</summary>
    public string? IndexPassphraseError => !ShowPassphraseBox
        ? null
        : IndexPassphrase.Length < 8
            ? "Use at least 8 characters — this key protects extracted document text."
            : null;

    public bool HasIndexPassphraseError => IndexPassphraseError is not null;

    /// <summary>The passphrase to hand the exporter, or null when no passphrase-keyed index should
    /// be written (index off, licence-bound instead, or not in Lab Mode at all).</summary>
    public string? EffectiveIndexPassphrase =>
        ShowIndexOptions && SaveSearchIndex && !IndexLicenceBound && !HasIndexPassphraseError
            ? IndexPassphrase
            : null;

    /// <summary>True only when a licence-keyed index should actually be written.</summary>
    public bool WantsLicenceBoundIndex => ShowIndexOptions && SaveSearchIndex && IndexLicenceBound;

    partial void OnContentExtractionChanged(bool value)
    {
        // Turning content extraction off leaves nothing to index — don't strand a ticked index
        // option that the operator can no longer see.
        if (!value)
            SaveSearchIndex = false;
        OnPropertyChanged(nameof(ShowIndexOptions));
        OnPropertyChanged(nameof(ShowPassphraseBox));
        OnPropertyChanged(nameof(IsValid));
    }

    public bool IsValid => Modules.Any(m => m.IsEnabled) && !HasIndexPassphraseError;

    /// <summary>Every enabled module. ForenSight.Core.ScanRunner's multi-collector overload (the same
    /// one the CLI's comma-separated -m already drives) takes this list directly — modules are
    /// independently toggleable checkboxes, not mutually exclusive.</summary>
    public IReadOnlyList<ICollectorModule> SelectedModules =>
        Modules.Where(m => m.IsEnabled).Select(m => m.Module).ToList();

    /// <summary>Guards <see cref="ApplyTemplate"/> against re-stomping manual toggle tweaks on repeat
    /// navigation to this step with the same template still selected. Cleared by
    /// <see cref="ResetForNewScan"/>.</summary>
    private string? _lastAppliedTemplateId;

    public ModuleSelectionViewModel(ModuleRegistry registry)
    {
        foreach (var module in registry.ForHost())
        {
            var item = new ModuleToggleItem { Module = module };
            item.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName != nameof(ModuleToggleItem.IsEnabled))
                    return;
                OnPropertyChanged(nameof(IsValid));
                OnPropertyChanged(nameof(SelectedModules));
                OnPropertyChanged(nameof(AllVisibleSelected));
                OnPropertyChanged(nameof(SelectAllLabel));
            };
            Modules.Add(item);
        }

        if (Modules.Count == 1)
            Modules[0].IsEnabled = true;
    }

    /// <summary>Sets the Live/Lab mode this VM gates the 4 Lab-only checkboxes on. Flipping to Live
    /// (<paramref name="lab"/> false) also zeroes all 4 flags immediately — the checkbox-hiding alone
    /// isn't the guard, the value itself can't survive a Live-mode transition regardless of whether
    /// <see cref="ApplyTemplate"/> happens to run again afterward (it may no-op on an unchanged
    /// template id, see below).</summary>
    public void SetLabMode(bool lab)
    {
        IsLabMode = lab;
        RefreshGrouping();
        if (!lab)
        {
            // Lab modules collect nothing in Live Triage, so leaving one ticked would put a module
            // in the run list that is guaranteed to return zero facts.
            foreach (var m in Modules.Where(m => m.LabOnly))
                m.IsEnabled = false;

            ContentExtraction = CarveUnallocated = EncryptionFileTriage = BitlockerRecoveryKey = HashAll = false;
            // Same reasoning as the Lab-only flags above: the index is Lab-Mode-only, so its state
            // must not survive a flip back to Live just because its controls got hidden.
            SaveSearchIndex = IndexLicenceBound = false;
            IndexPassphrase = "";
        }
    }

    /// <summary>Pre-populate module toggles + opt-in flags from the operator's selected scan template
    /// (Gateway #18 §6.1) — a REQUEST only, same as the CLI's --template: still routed through this
    /// VM's own registry-filtered <see cref="Modules"/> list, never bypassing it (a template id the
    /// registry doesn't expose for this host/license simply isn't in <see cref="Modules"/> to enable).
    /// No-ops if the same template id was already applied, so returning to this step doesn't stomp a
    /// manual tweak.</summary>
    public void ApplyTemplate(ScanTemplate template)
    {
        if (template.Id == _lastAppliedTemplateId)
            return;
        _lastAppliedTemplateId = template.Id;

        foreach (var item in Modules)
            item.IsEnabled = template.ModuleIdsOrEmpty.Contains(item.Id, StringComparer.OrdinalIgnoreCase);

        CaptureRam = template.Flag("captureRam");
        RecoverFileVaultSnapshots = template.Flag("recoverFileVaultSnapshots");
        // Lab-only flags: never set true while Live mode is active, no matter what the template's own
        // flag bag says — closes the gap a misconfigured/USB-override template could otherwise smuggle
        // a Lab-only flag through with (§4 point 2's "template is a request, never a second access-
        // control path" reasoning, applied to opt-in flags the same way it already applies to module
        // ids). IsLabMode reflects the caller's SetLabMode call, made right before this one.
        ContentExtraction = IsLabMode && template.Flag("contentExtraction");
        CarveUnallocated = IsLabMode && template.Flag("carveUnallocated");
        EncryptionFileTriage = IsLabMode && template.Flag("encryptionFileTriage");
        BitlockerRecoveryKey = IsLabMode && template.Flag("bitlockerRecoveryKey");
        HashAll = IsLabMode && template.Flag("hashAll");
        WifiPasswords = template.Flag("wifiPasswords");
    }

    /// <summary>Clears every toggle plus the "already applied" guard, so a fresh scan re-applies
    /// whatever template is selected even if it's the same id as before. Called on "start new scan".</summary>
    public void ResetForNewScan()
    {
        _lastAppliedTemplateId = null;
        IsLabMode = false;
        foreach (var m in Modules)
            m.IsEnabled = false;
        CaptureRam = ContentExtraction = CarveUnallocated = EncryptionFileTriage = BitlockerRecoveryKey = false;
        HashAll = WifiPasswords = false;
        RecoverFileVaultSnapshots = false;
        SaveSearchIndex = IndexLicenceBound = false;
        IndexPassphrase = "";
    }
}
