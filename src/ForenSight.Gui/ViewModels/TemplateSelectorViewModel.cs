using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Modules.Common;

namespace ForenSight.Gui.ViewModels;

/// <summary>One selectable scan-template card (UI.md §9.1). Wraps the real Gateway #18
/// <see cref="ScanTemplate"/> catalog entry — no invented GUI-only template concept, this is
/// the identical template a <c>--template</c> CLI run would resolve.</summary>
public sealed partial class ScanTemplateCardViewModel : ObservableObject
{
    public required ScanTemplate Template { get; init; }
    public string Title => Template.Label;

    public string Description
    {
        get
        {
            var moduleCount = Template.ModuleIdsOrEmpty.Count;
            var mode = Template.Lab ? "Lab" : "Live";
            var flagCount = Template.Flags?.Count(kv => kv.Value) ?? 0;
            var flagSuffix = flagCount > 0 ? $" · {flagCount} optional setting{(flagCount == 1 ? "" : "s")}" : "";
            return $"{moduleCount} modules · {mode}{flagSuffix}";
        }
    }

    /// <summary>Plain-language line for the preset card; an unknown (USB override) template falls back to its counts.</summary>
    public string Blurb => Template.Id switch
    {
        "quick-triage" => "Browsers, recent activity, encryption, running processes",
        "usb-device-focus" => "USB and external device history",
        "full-forensic-sweep" => "Every module, including Lab",
        "custom" => "Select each module manually",
        _ => Description,
    };

    public string Chip => Template.Id == "custom" ? "Manual Selection" : $"{Template.ModuleIdsOrEmpty.Count} modules";

    [ObservableProperty]
    private bool _isSelected;
}

public sealed partial class TemplateSelectorViewModel : ViewModelBase
{
    /// <summary>Real catalog (Gateway #18 §6.1) — embedded default catalog + any USB override, the
    /// same resolution <see cref="TemplateResolver.LoadAll"/> gives a CLI caller — plus one synthetic
    /// "Custom / Manual Selection" entry (empty module list, not Lab, no flags) built here so "no
    /// template" is a real, always-selectable catalog entry rather than a null special case
    /// downstream in <see cref="ModuleSelectionViewModel"/>. Unfiltered — <see cref="FilteredTemplates"/>
    /// is what the card list actually binds to.</summary>
    public IReadOnlyList<ScanTemplateCardViewModel> Templates { get; private set; }

    [ObservableProperty]
    private ScanTemplateCardViewModel _selected;

    /// <summary>Case/incident number — MANDATORY. Flows through to <see cref="ScanRunner.RunAsync"/>'s
    /// <c>caseNumber</c> param and into <c>ScanMetadata</c> for the report, and gates
    /// <see cref="IsValid"/> so no scan can run unattributed. Still never influences template
    /// resolution or module selection.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CaseNumberError), nameof(HasCaseNumberError), nameof(IsValid))]
    private string _caseNumber = "";

    /// <summary>The report output folder — the ONLY path the scan ever writes to. Lives on this
    /// screen (with the case number) rather than buried under the volume list, so it is the first
    /// thing decided and cannot be scrolled past. The operator can browse to change it.
    ///
    /// Defaults to the TOOL MEDIUM — ForenSight/cases, or the bundle root when cases/ was not
    /// provisioned — because the alternative defaulted a live-triage exhibit onto the operator's own
    /// Desktop, which on scene is the machine under investigation. Writing the report there puts
    /// evidence on the exhibit, which is the read-only pillar failing in the one place it is most
    /// visible. The stick the tool runs from is the correct destination.
    ///
    /// Only when there is no bundle (a dev build, a loose binary) does it fall back to the Desktop,
    /// resolved through <see cref="OperatorPaths"/> rather than SpecialFolder directly: under sudo,
    /// SpecialFolder answers for the ELEVATED account — on a real host a completed one-hour Lab scan
    /// wrote its whole exhibit to /var/root/Desktop, which the operator's own account cannot even
    /// list. They watched it finish and concluded no report had been written.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsValid))]
    private string _outputDirectory = ToolBundle.Found
        ? ToolBundle.DefaultOutputDirectory()
        : Path.Combine(OperatorPaths.Desktop, "ForenSight-Reports");

    /// <summary>Inline validation message, or null when the case number is acceptable. The rule
    /// itself lives in <see cref="ForenSight.Core.CaseNumber"/> so the CLI enforces exactly the
    /// same thing — this screen only decides WHEN to show the message, never what it says.</summary>
    public string? CaseNumberError => ForenSight.Core.CaseNumber.Validate(CaseNumber);

    public bool HasCaseNumberError => CaseNumberError is not null;

    /// <summary>Whether the inline message is actually rendered. Starts FALSE so a freshly-opened
    /// wizard doesn't greet the operator with a red error on a field they haven't touched yet —
    /// it is raised only when they actually try to move on (see <c>MainWindowViewModel.Next</c>),
    /// and drops again the instant the value becomes valid, which doubles as the confirmation that
    /// what they typed is accepted.</summary>
    [ObservableProperty]
    private bool _showCaseNumberError;

    partial void OnCaseNumberChanged(string value)
    {
        if (!HasCaseNumberError)
            ShowCaseNumberError = false;
    }

    /// <summary>Called when the operator tries to leave this step while it is still invalid.</summary>
    public void RevealValidation() => ShowCaseNumberError = HasCaseNumberError;

    /// <summary>Live Triage vs Lab Mode — the FIRST decision in this round's mode-first flow.
    /// Everything else (which template cards are selectable, which of
    /// <see cref="ModuleSelectionViewModel"/>'s 4 Lab-only opt-in flags are reachable) derives FROM
    /// this; a template's own <see cref="ScanTemplate.Lab"/> field is no longer read as the source
    /// of truth for <c>ScanSession.LabMode</c> — <see cref="MainWindowViewModel"/> reads THIS
    /// property instead. Defaults to Live (false), the safe on-scene default.</summary>
    [ObservableProperty]
    private bool _isLabMode;

    /// <summary>The card list the Template step actually shows: same Lab-ness as
    /// <see cref="IsLabMode"/>, plus the synthetic Custom card (id "custom"), which is reachable in
    /// either mode — it carries no Lab-only module/flag pre-population for
    /// <see cref="ModuleSelectionViewModel.ApplyTemplate"/> to leak through regardless of which mode
    /// it's picked in. Recomputed (not cached) — <see cref="OnIsLabModeChanged"/> re-raises the
    /// change notification, same pattern <c>MainWindowViewModel.SidebarToggleGlyph</c> already uses
    /// for a computed property with no backing field of its own.</summary>
    public IEnumerable<ScanTemplateCardViewModel> FilteredTemplates =>
        Templates.Where(t => t.Template.Id == "custom" || t.Template.Lab == IsLabMode);

    public TemplateSelectorViewModel()
    {
        Templates = BuildCards(SidecarBase.Resolve());

        // "custom" (no modules, no flags) is the default BECAUSE the Template step no longer renders
        // named-template cards: mode is the only choice there, and the operator picks modules
        // explicitly on the next step. Defaulting to a named template (it was quick-triage) would
        // silently pre-toggle modules nobody chose, and — since "custom" is the only card present in
        // BOTH modes — would also leave a Live-only template selected after switching to Lab.
        _selected = Templates.FirstOrDefault(t => string.Equals(t.Template.Id, "custom", StringComparison.OrdinalIgnoreCase))
            ?? Templates[0];
        _selected.IsSelected = true;
    }

    // Catalog from the effective sidecar (embedded default + any override there), plus the synthetic Custom card.
    private static List<ScanTemplateCardViewModel> BuildCards(string sidecarBase)
    {
        var catalog = TemplateResolver.LoadAll(sidecarBase, ScanTemplateCatalogSource.ReadEmbeddedJson());
        var cards = catalog.Select(t => new ScanTemplateCardViewModel { Template = t }).ToList();
        cards.Add(new ScanTemplateCardViewModel
        {
            Template = new ScanTemplate("custom", "Custom / Manual Selection", new List<string>(), false, new Dictionary<string, bool>(), new List<string>()),
        });
        return cards;
    }

    /// <summary>Re-reads the template list when the sidecar folder changes, keeping the current selection by id.</summary>
    public void ReloadTemplates(string sidecarBase)
    {
        var id = Selected.Template.Id;
        Templates = BuildCards(sidecarBase);
        Select(Templates.FirstOrDefault(t => t.Template.Id == id) ?? Templates.First(t => t.Template.Id == "custom"));
        OnPropertyChanged(nameof(Templates));
        OnPropertyChanged(nameof(FilteredTemplates));
    }

    [RelayCommand]
    public void Select(ScanTemplateCardViewModel option)
    {
        foreach (var t in Templates)
            t.IsSelected = ReferenceEquals(t, option);
        Selected = option;
    }

    /// <summary>Switches Live/Lab (bound by the two mode-pill taps in the view). If the
    /// currently-selected card falls outside the newly-filtered list — e.g. Lab's
    /// full-forensic-sweep was selected, then the operator flips back to Live — <see cref="OnIsLabModeChanged"/>
    /// falls back to the first card in the new filtered set below, so <see cref="Selected"/> never
    /// points at a hidden card.</summary>
    public void SetMode(bool lab) => IsLabMode = lab;

    partial void OnIsLabModeChanged(bool value)
    {
        OnPropertyChanged(nameof(FilteredTemplates));
        if (!FilteredTemplates.Any(t => ReferenceEquals(t, Selected)))
            Select(FilteredTemplates.First());
    }

    public bool IsValid => Selected is not null && !HasCaseNumberError && !HasTimeZoneError && !string.IsNullOrWhiteSpace(OutputDirectory);

    /// <summary>Every zone the report can open in: three pinned shortcuts, then every IANA id. Offsets come from embedded tz data only.</summary>
    public IReadOnlyList<TimeZoneOption> TimeZoneOptions => TimeZoneOptionList.Value;

    private static readonly Lazy<List<TimeZoneOption>> TimeZoneOptionList = new(() =>
    {
        var system = DisplayTimeZone.SystemZone();
        var list = new List<TimeZoneOption>
        {
            // Id null = "system default", so ScanRunner discloses it exactly as the CLI's no --timezone run does.
            new(null, system.Resolved ? Label(system.Id) + "  ·  this computer" : "UTC  ·  this computer's time zone could not be resolved"),
            new(DisplayTimeZone.Utc, "UTC"),
        };
        list.AddRange(DisplayTimeZone.AllIds.Select(id => new TimeZoneOption(id, Label(id))));
        return list;
    });

    // "Asia/Kolkata (UTC+05:30)" becomes "Asia/Kolkata, UTC+05:30", the form the design shows.
    private static string Label(string id) => System.Text.RegularExpressions.Regex.Replace(DisplayTimeZone.Describe(id), @"^(.+?) \((UTC.*)\)$", "$1, $2");

    /// <summary>The zone picked from the list. Defaults to the machine's own zone (the examined machine in live triage).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimeZoneId), nameof(TimeZoneError), nameof(HasTimeZoneError), nameof(IsValid))]
    private TimeZoneOption? _selectedTimeZone = TimeZoneOptionList.Value[0];

    /// <summary>The box's text; typed text that was not picked from the list is resolved through the same rule as the CLI.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimeZoneId), nameof(TimeZoneError), nameof(HasTimeZoneError), nameof(IsValid))]
    private string? _timeZoneText;

    /// <summary>IANA id handed to the scan; null = system default (the System pin, or an empty box).</summary>
    public string? TimeZoneId => SelectedTimeZone is { } picked ? picked.Id : ResolveTyped(TimeZoneText);

    public string? TimeZoneError =>
        SelectedTimeZone is null && !string.IsNullOrWhiteSpace(TimeZoneText) && ResolveTyped(TimeZoneText) is null
            ? DisplayTimeZone.Validate(TimeZoneText)
            : null;

    public bool HasTimeZoneError => TimeZoneError is not null;

    // Accepts a bare id ("Europe/London") or a label's id part ("Europe/London (UTC+00:00 …)").
    private static string? ResolveTyped(string? text) =>
        string.IsNullOrWhiteSpace(text) ? null
            : DisplayTimeZone.Normalize(text) ?? DisplayTimeZone.Normalize(text.Split(new[] { " (", ", UTC" }, 2, StringSplitOptions.None)[0]);

    /// <summary>Write case.sqlite beside the report. Ticked by default, matching the CLI (--no-db opts out).</summary>
    [ObservableProperty]
    private bool _saveCaseDatabase = true;

    /// <summary>Hash Collected Files: read every file the results name once for MD5 and SHA-256. Unticked by default, matching the CLI (--hash-collected opts in).</summary>
    [ObservableProperty]
    private bool _hashCollectedFiles;
}

/// <summary>One time-zone choice; <see cref="ToString"/> is what the type-to-search box shows and filters on.</summary>
public sealed record TimeZoneOption(string? Id, string Label)
{
    public override string ToString() => Label;
}
