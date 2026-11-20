using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using ForenSight.Core;

using ForenSight.Gui.Models;

namespace ForenSight.Gui.ViewModels;

/// <summary>One module toggle (UI.md §9.3 — cyan = on). The list itself comes straight from
/// <see cref="ModuleRegistry.ForHost"/>; this VM never hardcodes an OS or license check —
/// that filtering already happened in the registry before this VM ever sees the list.</summary>
/// <summary>One card on the Modules screen: a titled category, or a single module when Title is empty.</summary>
public sealed record ModuleCard(string Title, string Subtitle, IReadOnlyList<ModuleToggleItem> Items)
{
    public bool HasTitle => Title.Length > 0;
}

/// <summary>A titled block of cards split into two columns balanced by content, so column bottoms end level without stretching any card.</summary>
public sealed record ModuleSection(string? Heading, IReadOnlyList<ModuleCard> Left, IReadOnlyList<ModuleCard> Right)
{
    public bool HasHeading => Heading is not null;
    public bool IsWide => Right.Count == 0 && Left.Count == 1;
    public bool IsSplit => !IsWide;
}

public sealed partial class ModuleToggleItem : ObservableObject
{
    public ModuleInfo Info => ModulePresentation.For(Id, LabOnly);
    public string IconName => Info.Icon;
    public string Description => Info.Description;
    public bool HasDescription => Info.Description.Length > 0;
    public string RowTooltip => Id;

    public required ICollectorModule Module { get; init; }
    public string Id => Module.Id;
    public string DisplayName => Module.DisplayName;
    public string SupportedOsLabel => string.Join(" · ", Module.SupportedOs.Select(OsNames.Display));

    /// <summary>Host-OS line is meaningless for a phone module.</summary>
    public bool ShowSupportedOs => Module.TargetKind == TargetKind.Computer;

    /// <summary>Read straight off the module, never inferred from its id.</summary>
    public bool LabOnly => Module.LabOnly;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowFolders), nameof(ShowOptionToggle), nameof(ShowOptionList))]
    private bool _isEnabled;

    /// <summary>The one-line options disclosure under an enabled module.</summary>
    public bool ShowOptionToggle => IsEnabled && (HasOptions || Folders is not null);
    public bool ShowOptionList => IsEnabled && IsExpanded;

    /// <summary>This module's own "search in" folder dropdown, for the big folder-walking modules only.</summary>
    public FolderScope? Folders { get; init; }

    public bool ShowFolders => Folders is not null && IsEnabled && IsExpanded;

    /// <summary>This module's own scan options, shown in a drawer under the row rather than as a
    /// separate screen or a global list at the bottom. Every option in the product already belongs
    /// to a specific module in the code; putting them anywhere else makes the operator carry
    /// "which module does this even change?" across a navigation step.</summary>
    public ObservableCollection<ModuleOptionItem> Options { get; } = new();

    public bool HasOptions => Options.Count > 0;

    /// <summary>One checkbox per report category on a phone's main module; empty on every other row.</summary>
    public ObservableCollection<PhoneCategoryItem> Categories { get; } = new();

    /// <summary>Plain-language note on what ticking decides (backup, Collector app, phone untouched).</summary>
    public string? CategoryHint { get; init; }

    public bool HasCategories => Categories.Count > 0;

    /// <summary>One control, one affordance: the count and the disclosure are the same button.</summary>
    public string OptionToggleLabel => IsExpanded
        ? "Hide Options"
        : (Options.Count == 0 ? "Choose Folders" : Options.Count == 1 ? "1 Option" : $"{Options.Count} Options") + (Folders is not null && Options.Count > 0 ? " · Folders" : "") + OptionCostNote;

    // Collapsed, the line still says what a cost-bearing option would do, so nothing with a cost hides behind the disclosure.
    private string OptionCostNote
    {
        get
        {
            var net = Options.Count(o => o.IsOffHost);
            return net > 0 ? $" · {net} {(net == 1 ? "uses" : "use")} the network" : "";
        }
    }

    /// <summary>Collapsed by default, so the common path — pick modules, go — looks exactly as it
    /// did before. A module with no options never shows a chevron.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OptionToggleLabel), nameof(ShowOptionList), nameof(ShowFolders))]
    private bool _isExpanded;

    /// <summary>Why this module is on, when it is on because a capability above needs it rather
    /// than because the operator picked it. Without it the row simply lights up alongside the
    /// capability and reads as a second, independent choice they never made.
    ///
    /// The row stays VISIBLE and stays ticked — an investigator must be able to see every module
    /// that is going to run. Hiding it would make the list shorter and the scan less accountable.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasRequiredByNote))]
    private string? _requiredByNote;

    public bool HasRequiredByNote => !string.IsNullOrEmpty(RequiredByNote);
}

/// <summary>One phone data category checkbox (catalog id + report label); ticked by default.</summary>
public sealed partial class PhoneCategoryItem : ObservableObject
{
    public PhoneCategoryItem(string id, string label) { Id = id; Label = label; }
    public string Id { get; }
    public string Label { get; }

    [ObservableProperty]
    private bool _isOn = true;
}

/// <summary>How loud an option's cost line should read.</summary>
public enum OptionTone
{
    /// <summary>Ordinary explanatory caption.</summary>
    Normal,
    /// <summary>Amber — this option costs serious scan time.</summary>
    Slow,
    /// <summary>Rose — this option sends traffic off the machine. The only three that do.</summary>
    OffHost,
}

/// <summary>
/// One scan option, rendered inside the module it belongs to. The flag's value still lives on
/// <see cref="ModuleSelectionViewModel"/> itself — this is a view onto that property, not a second
/// copy of it, so <c>MainWindowViewModel</c> keeps reading <c>ModuleStep.HashAll</c> and friends
/// exactly as before and no flag can drift between two owners.
/// </summary>
public sealed partial class ModuleOptionItem : ObservableObject
{
    private readonly Func<bool> _read;
    private readonly Action<bool> _write;
    private readonly Func<bool>? _isAvailable;

    /// <summary>Whether the checkbox can be changed right now; null predicate = always.</summary>
    public bool IsAvailable => _isAvailable?.Invoke() ?? true;

    public ModuleOptionItem(string name, string flag, string cost, Func<bool> read, Action<bool> write,
        OptionTone tone = OptionTone.Normal, HostOs? onlyOn = null, bool neverInSelectAll = false, string? warning = null,
        Func<bool>? isAvailable = null)
    {
        _isAvailable = isAvailable;
        Warning = warning;
        Name = name;
        Flag = flag;
        Cost = cost;
        Tone = tone;
        OnlyOn = onlyOn;
        NeverInSelectAll = neverInSelectAll;
        _read = read;
        _write = write;
    }

    public string Name { get; }

    /// <summary>The CLI flag this mirrors, shown so an operator can reproduce the run headlessly.</summary>
    public string Flag { get; }

    /// <summary>What ticking it costs, in the operator's language — never a restatement of the name.</summary>
    public string Cost { get; }

    public OptionTone Tone { get; }

    /// <summary>Extra amber line shown only while the option is ticked.</summary>
    public string? Warning { get; }
    public bool ShowWarning => Warning is not null && IsOn;
    /// <summary>The cost chip shown beside the name ("Uses the network", "Reads account secrets", "Slow").</summary>
    public string? Tag => ModulePresentation.OptionTag(Flag, Tone == OptionTone.Slow);
    public bool HasTag => Tag is not null;
    public bool IsSlow => Tone == OptionTone.Slow;
    public bool IsOffHost => Tone == OptionTone.OffHost;

    /// <summary>The one OS this option does anything on, or null when it applies everywhere. The
    /// module list is already OS-filtered by the registry, but a handful of options sit on
    /// cross-platform modules and read a single OS's artifact — BitLocker keys, Windows servicing
    /// records, FileVault snapshots.</summary>
    public HostOs? OnlyOn { get; }

    /// <summary>Set on an option that turns a minutes-long scan into an hours-long one. Slow alone is
    /// not the bar — plenty of worthwhile options cost time — this is for the ones that change the
    /// ORDER OF MAGNITUDE, where an operator pressing one button gets a scan that outlasts the
    /// search. Still tickable by hand, and the card now states what it costs.</summary>
    public bool NeverInSelectAll { get; }

    /// <summary>Whether "Select all" may tick this. Excluded: the three options that put traffic on
    /// the network, any option for an OS this is not, and anything marked
    /// <see cref="NeverInSelectAll"/>. All are still tickable by hand — this governs only what one
    /// button arms on the operator's behalf.</summary>
    public bool IncludeInSelectAll =>
        Tone != OptionTone.OffHost
        && !NeverInSelectAll
        && (OnlyOn is null || OnlyOn == HostOsDetector.Current);

    public bool IsOn
    {
        get => _read();
        set
        {
            if (_read() == value)
                return;
            _write(value);
            OnPropertyChanged();
            OnPropertyChanged(nameof(ShowWarning));
        }
    }

    /// <summary>Re-reads the underlying flag — called when something other than this row changed it
    /// (a template applying, or Lab Mode flipping off and zeroing the Lab-only flags).</summary>
    public void Refresh() { OnPropertyChanged(nameof(IsOn)); OnPropertyChanged(nameof(ShowWarning)); OnPropertyChanged(nameof(IsAvailable)); }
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
    public string LiveSectionHeading => ShowLabSection ? "Live Triage Modules" : "Modules to Run";

    /// <summary>The card grid: each section's cards go to whichever column is shorter so far (by rough row weight).</summary>
    public IReadOnlyList<ModuleSection> CardSections
    {
        get
        {
            static double Weight(ModuleCard c) => (c.HasTitle ? 1.3 : 0.4) + c.Items.Sum(m => 1.0 + (m.Description.Length > 90 ? 0.35 : 0) + (m.HasOptions ? 0.35 : 0));
            static ModuleSection Balance(string? heading, IEnumerable<ModuleCard> cards)
            {
                var list = cards.ToList();
                if (list.Count == 1) return new(heading, list, Array.Empty<ModuleCard>());
                var (l, r) = (new List<ModuleCard>(), new List<ModuleCard>()); double wl = 0, wr = 0;
                foreach (var c in list) if (wl <= wr) { l.Add(c); wl += Weight(c) + 0.3; } else { r.Add(c); wr += Weight(c) + 0.3; }
                return new(heading, l, r);
            }
            var sections = new List<ModuleSection>();
            var lab = LabModules.ToList();
            sections.Add(Balance(lab.Count > 0 ? "Live Triage" : null, LiveModules.Select(m => new ModuleCard("", "", new[] { m }))));
            if (lab.Count > 0) sections.Add(Balance("Lab — Deeper Analysis for the Lab", lab.Select(m => new ModuleCard("", "", new[] { m }))));
            return sections;
        }
    }

    private void RefreshGrouping()
    {
        OnPropertyChanged(nameof(CardSections));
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

    public string SelectAllLabel => AllVisibleSelected ? "Clear All" : "Select All";

    // ---- Malware detection ---------------------------------------------------------------------
    // An investigator looks for "malware detection", not for "fingerprint every file" buried inside
    // a module called File Types. That checkbox was developer language: we knew it fed the malware
    // pipeline, nobody else would.
    //
    // It is not a module of its own, and must not become one — a second collector would hash every
    // file a second time. Same call as the report's Malware Detection view: present the capability
    // by name, run it on the module that already does the work. File Types is switched on
    // automatically and the card says so, so nothing happens off-screen.

    private const string FileCategoryModuleId = "crossplatform.filecategory";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MalwareDetectionNote), nameof(MalwareDetectionCost), nameof(HasMalwareDetectionCost))]
    private bool _malwareDetection;

    /// <summary>Lab-only. The pipeline reads and fingerprints file bodies wherever the operator
    /// points it — that is the deep work Live Triage exists to avoid on-scene.</summary>
    public bool ShowMalwareDetection => IsLabMode;

    // ---- per-module folder dropdowns ----------------------------------------------------------------

    /// <summary>--hash-scope: the widened malware sweep, on the Malware detection card.</summary>
    public FolderScope MalwareScope { get; } = new("Search In", "Malware search");

    /// <summary>--content-scope: Document Text, whose output keyword search reads.</summary>
    public FolderScope DocumentScope { get; } = new("Search In", "Document Text");

    /// <summary>--deleted-scope: a REPORTING filter — recovery still reads the whole volume.</summary>
    public FolderScope DeletedScope { get; } = new("Show Deleted Files From", "The deleted-files report",
        "will not be reported. Recovery still reads the whole volume and those deleted files remain in the evidence");

    // Nothing ticked means the drives chosen on the Scope step — never "every fixed drive on the host",
    // which on Windows includes a USB SSD such as the ForenSight drive itself.
    public IReadOnlyList<string> SelectedHashRoots =>
        !IsLabMode || !MalwareDetection ? Array.Empty<string>()
        : MalwareScope.Selected is { Count: > 0 } chosen ? chosen : _scanRoots;

    private IReadOnlyList<string> _scanRoots = Array.Empty<string>();

    // Pre-ticked: where each module's evidence most often lives. Pictures is left for the operator to
    // add — OCR of a photo library was 17 of 37 minutes on a real Lab sweep.
    private static readonly HashSet<string> DocumentDefaults = new(StringComparer.OrdinalIgnoreCase) { "Desktop", "Documents", "Downloads" };
    private static readonly HashSet<string> MalwareDefaults = new(StringComparer.OrdinalIgnoreCase) { "Users", "ProgramData", "home", "Applications", "Library", "opt", "tmp" };

    public IReadOnlyList<string> SelectedContentRoots => IsLabMode ? DocumentScope.Selected : Array.Empty<string>();

    public IReadOnlyList<string> SelectedDeletedRoots => DeletedScope.Selected;

    /// <summary>Called on entering this step with the volumes ticked on the Scope step. User folders lead
    /// for the modules that read people's files; malware keeps the top-level list, system folders included,
    /// because that is where a planted binary blends in best.</summary>
    public void SetScanRoots(IReadOnlyList<string> roots)
    {
        _scanRoots = roots;
        static string Leaf(string d) => Path.GetFileName(d.TrimEnd('/', '\\')) is { Length: > 0 } n ? n : d;
        var top = roots.SelectMany(r => FolderScope.TopLevelFolders(r).Select(d => (Path: d, Name: Leaf(d), Volume: r))).ToList();
        var user = roots.SelectMany(r => FolderScope.UserFolders(r).Select(u => (u.Path, u.Name, Volume: r))).ToList();
        MalwareScope.Rebuild(top.Select(t => (t.Path, t.Name, t.Volume, MalwareDefaults.Contains(t.Name))));
        DocumentScope.Rebuild(user.Select(u => (u.Path, u.Name, u.Volume, DocumentDefaults.Contains(Leaf(u.Path))))
            .Concat(top.Select(t => (t.Path, t.Name, t.Volume, false))));
        // Deleted files: every user folder pre-ticked — what a person deleted, not OS churn (operator, 2026-10-02).
        DeletedScope.Rebuild(user.Select(u => (u.Path, u.Name, u.Volume, true))
            .Concat(top.Select(t => (t.Path, t.Name, t.Volume, false))));
    }

    partial void OnMalwareDetectionChanged(bool value)
    {
        var fileTypes = Modules.FirstOrDefault(m => m.Id == FileCategoryModuleId);
        if (fileTypes is not null)
        {
            if (value)
                fileTypes.IsEnabled = true;

            // The row lights up either way. This is what stops it reading as a second choice the
            // operator did not make — it is left ticked and visible, and told to say why.
            fileTypes.RequiredByNote = value
                ? "Required by Malware Detection, which uses this module to read and hash files."
                : null;
        }

        // Widening the sweep is meaningless with the pipeline off; leaving it set would arm a
        // whole-volume read the operator thinks they switched off.
        if (!value)
            HashAll = false;

        OnPropertyChanged(nameof(IsValid));
        OnPropertyChanged(nameof(SelectedModules));
        RefreshOptions();
    }

    /// <summary>What the operator needs to know before this can find anything. Two states are easy
    /// to confuse and both look like "no malware found": the sidecar carrying no known-bad set at
    /// all, and a scan that simply matched nothing.</summary>
    public string MalwareDetectionNote => !MalwareDetection
        ? "Off. No files are hashed, so the scan records nothing about malware."
        : "File Types is switched on automatically to read and hash the files. Without a known-bad hash set in the reference data, no files are hashed and the report states this.";

    /// <summary>How long this scan will take because of what is ticked, stated on the card itself
    /// rather than inside the option drawer.
    ///
    /// "Select all" arms <c>--hash-all</c>, which turns a minutes-long pass into an hours-long one by
    /// reading and fingerprinting every file in scope. An operator who pressed one button to select
    /// everything has no reason to expect that, and the only place it was ever said was a paragraph
    /// inside a collapsed drawer. On scene, an unexpected multi-hour scan is not a nuisance — it is
    /// the difference between finishing the search and not.</summary>
    public string MalwareDetectionCost => !MalwareDetection
        ? ""
        : HashAll
            ? "Every readable file in the selected folders is hashed. This can take several hours on a full disk. " +
              "Turn off Hash All Files for the faster pass."
            : "Faster pass: Downloads, Desktop, removable media and recognised file types. " +
              "Turn on Hash All Files to hash every readable file.";

    public bool HasMalwareDetectionCost => MalwareDetectionCost.Length > 0;

    /// <summary>The malware pipeline's own options. Same rows as any module's, so they read and
    /// behave identically.</summary>
    public IReadOnlyList<ModuleOptionItem> MalwareOptions { get; }

    /// <summary>Everything currently rendered — in Live Triage that excludes the lab modules, so
    /// "Select all" can never silently arm a module the operator cannot see.</summary>
    private IEnumerable<ModuleToggleItem> VisibleModules => LabModules.Concat(LiveModules);

    /// <summary>Every option row currently on screen — the options of the visible modules, plus the
    /// malware pipeline's own, which belongs to a card rather than a module row.</summary>
    private IEnumerable<ModuleOptionItem> VisibleOptions =>
        VisibleModules.SelectMany(m => m.Options).Concat(ShowMalwareDetection ? MalwareOptions : Enumerable.Empty<ModuleOptionItem>());

    /// <summary>One button for the whole screen: modules, the capability cards that are not modules,
    /// and the options inside each module.
    ///
    /// It used to tick the module rows and nothing else, which left an operator who pressed it with
    /// every module armed and every option inside them still off — the screen looked selected and
    /// was not. Turning ON skips what an operator would not want armed on their behalf: the three
    /// options that put traffic on the network, and options belonging to an OS this is not
    /// (see <see cref="ModuleOptionItem.IncludeInSelectAll"/>). Turning OFF clears everything,
    /// exclusions included — "clear all" that leaves something set is a lie.
    ///
    /// The saved-search-index card is deliberately not swept: it is not a plain checkbox but a key
    /// choice plus a passphrase, and arming it from here would leave the screen unable to continue
    /// until the operator typed one.</summary>
    [CommunityToolkit.Mvvm.Input.RelayCommand]
    private void ToggleSelectAll()
    {
        var turnOn = !AllVisibleSelected;
        foreach (var m in VisibleModules)
            m.IsEnabled = turnOn;

        // Before the options: turning this off zeroes --hash-all on its way through, so setting it
        // afterwards would undo an option we had just ticked.
        if (ShowMalwareDetection)
            MalwareDetection = turnOn;

        foreach (var option in VisibleOptions)
            option.IsOn = turnOn && option.IncludeInSelectAll;

        RefreshOptions();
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
    [ObservableProperty]
    private string _sidecarSummary = SidecarStatus.Describe(SidecarBase.Resolve());

    /// <summary>Read-only echo of the Settings performance choice ("Performance: Auto (4 modules · N workers) — change in Settings").</summary>
    [ObservableProperty]
    private string _performanceSummary = "";

    /// <summary>Whether this process is running elevated, and what an unelevated one silently gives
    /// up. ForenSight is an elevated-only tool, but on macOS nothing stops it starting unprivileged —
    /// the licence gate reads the storage-controller serial without root there — and the result is a
    /// scan that completes, reports no error, and quietly returns names-only rows for every
    /// root-gated artifact. A saved Wi-Fi table with 63 SSIDs and no connection history for any of
    /// them looks like a machine that never connected to anything, which is a false statement in an
    /// evidence document. Every gap IS recorded in footprint.json; nobody reads that before starting
    /// a scan, which is the whole point of putting it on this screen.</summary>
    public bool IsUnprivileged { get; } = !Environment.IsPrivilegedProcess;

    public bool IsElevated => !IsUnprivileged;

    /// <summary>A phone scan needs no root, so the warning stays off it.</summary>
    public bool ShowUnprivilegedWarning => IsUnprivileged && !IsPhoneTarget;

    /// <summary>Stated in BOTH directions, deliberately. An absent warning is not a confirmation:
    /// an operator who elevates and sees nothing cannot tell "it worked" from "the check is broken"
    /// or "I forgot to look" — which is the same broken-vs-legitimately-empty trap this codebase
    /// fights everywhere else, in UI form. sudo also caches credentials per terminal for a few
    /// minutes, so an elevated launch often does not prompt at all and there is nothing else on
    /// screen to confirm it took.</summary>
    /// <summary>Where this run's report will actually be written, stated on the module screen when
    /// elevation redirected it. Under sudo the platform reports the ELEVATED account's Desktop, and a
    /// completed scan then writes its exhibit somewhere the operator's own account cannot list.</summary>
    public static string OutputRedirectNote =>
        OperatorPaths.RedirectedFromElevatedAccount
            ? $" Reports are written under the operator's own account ({OperatorPaths.Desktop}), not the " +
              "administrator account. Check the report folder on the first screen."
            : "";

    public string PrivilegeSummary { get; } = Environment.IsPrivilegedProcess
        ? "Running as administrator. Administrator-only artefacts can be read: saved Wi-Fi history " +
          "and passwords, other users' files, raw volume reads and deleted-file recovery. On macOS, Safari history, " +
          "Messages, Mail and the privacy permissions database also need Full Disk Access for the launching program." + OutputRedirectNote
        : "Not running as administrator. Artefacts that need it are incomplete or missing: saved Wi-Fi history " +
          "and passwords, other users' files, raw volume reads and deleted-file recovery. The report lists each gap. " +
          "Restart ForenSight as administrator to include them.";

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

    /// <summary>GUI mirror of <c>--no-ocr</c> (inverted): ticked = OCR on, the default.</summary>
    [ObservableProperty]
    private bool _ocr = true;

    /// <summary>GUI mirror of <c>--hash-all</c>. Lab-only, matching the CLI contract: it widens the
    /// sweep from the high-value directories to every readable file on the chosen roots and hands
    /// that sweep to size-less known-bad sets — exactly the heavy work Live Triage exists to avoid.
    /// The 500MB per-file cap still applies, here as everywhere.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MalwareDetectionCost), nameof(HasMalwareDetectionCost))]
    private bool _hashAll;

    // ---- flags that existed only on the CLI until now -----------------------------------------
    // Each is shown inside the module that reads it (see OptionsFor), never as a global list.

    [ObservableProperty]
    private bool _allEventIds;

    [ObservableProperty]
    private bool _allLogRecords;

    [ObservableProperty]
    private bool _allContainerLogs;

    [ObservableProperty]
    private bool _keepServicingArtifacts;

    [ObservableProperty]
    private bool _includeSystemDeletions;

    [ObservableProperty]
    private bool _hideUnknownLocationDeleted;

    [ObservableProperty]
    private bool _allFilesystemRecords;

    [ObservableProperty]
    private bool _carveWholeDisk;

    [ObservableProperty]
    private bool _screenshot;

    /// <summary>The three flags below are the only ones in the product that send traffic off this
    /// machine. They are rendered with their own warning treatment for that reason — burying them
    /// among ordinary "show more rows" toggles would be dishonest in an offline-first tool.</summary>
    [ObservableProperty]
    private bool _activeNetworkSweep;

    [ObservableProperty]
    private bool _reverseDns;

    [ObservableProperty]
    private bool _externalIp;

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

    partial void OnIsLabModeChanged(bool value) => OnPropertyChanged(nameof(ShowMalwareDetection));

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
            ? "Use at least 8 characters. The passphrase protects the extracted document text."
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
        RefreshOptions(); // the OCR row is only available while this is on
    }

    // ---- scan limits ---------------------------------------------------------------------------
    // The only two settings that belong to no single module, so they are the only two that sit
    // outside a module row. Both are free text so "leave it alone" is the empty string rather than
    // a number the operator has to reason about.

    /// <summary>GUI mirror of <c>--since</c>. Blank means no age cutoff.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsValid), nameof(LimitsError), nameof(HasLimitsError))]
    private string _staleAfterDays = "";

    /// <summary>GUI mirror of <c>--report-fact-cap</c>. Blank means the built-in default.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsValid), nameof(LimitsError), nameof(HasLimitsError))]
    private string _reportFactCap = "";

    /// <summary>Days after which a fact is classified stale, or null for no cutoff. Stale facts are
    /// never dropped — they move behind the report's noise toggle and stay in facts.json in full.</summary>
    public int? EffectiveStaleAfterDays =>
        int.TryParse(StaleAfterDays, out var days) && days > 0 ? days : null;

    public int? EffectiveReportFactCap =>
        int.TryParse(ReportFactCap, out var cap) && cap > 0 ? cap : null;

    /// <summary>A typo'd limit must not silently become "no limit" — that would change the report's
    /// contents while looking like it was honoured.</summary>
    public string? LimitsError =>
        StaleAfterDays.Length > 0 && EffectiveStaleAfterDays is null
            ? "Enter a whole number of days, or leave blank for no age limit."
            : ReportFactCap.Length > 0 && EffectiveReportFactCap is null
                ? "Enter a whole number of rows, or leave blank for the default."
                : null;

    public bool HasLimitsError => LimitsError is not null;

    public bool IsValid => Modules.Any(m => m.IsEnabled) && !HasIndexPassphraseError && !HasLimitsError;

    /// <summary>Every enabled module. ForenSight.Core.ScanRunner's multi-collector overload (the same
    /// one the CLI's comma-separated -m already drives) takes this list directly — modules are
    /// independently toggleable checkboxes, not mutually exclusive.</summary>
    public IReadOnlyList<ICollectorModule> SelectedModules =>
        Modules.Where(m => m.IsEnabled).Select(m => m.Module).ToList();

    /// <summary>The phone category ids to collect, or null for all (the default path). Nothing ticked is an empty set: the Device row only,
    /// kept valid on purpose so the scan still records which phone was examined.</summary>
    public IReadOnlySet<string>? PhoneCategories
    {
        get
        {
            var phone = Modules.FirstOrDefault(m => m.IsEnabled && m.HasCategories);
            if (phone is null || phone.Categories.All(c => c.IsOn))
                return null;
            return phone.Categories.Where(c => c.IsOn).Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        }
    }

    /// <summary>Guards <see cref="ApplyTemplate"/> against re-stomping manual toggle tweaks on repeat
    /// navigation to this step with the same template still selected. Cleared by
    /// <see cref="ResetForNewScan"/>.</summary>
    private string? _lastAppliedTemplateId;

    /// <summary>Every module row for each target kind, built once. <see cref="Modules"/> shows the rows for
    /// the kind the Scope step chose (this computer, or a phone) — the registry decides what each kind
    /// offers, this VM never hardcodes it.</summary>
    private readonly Dictionary<TargetKind, List<ModuleToggleItem>> _itemsByKind = new();

    /// <summary>What the Scope step chose to examine.</summary>
    public TargetKind TargetKind { get; private set; } = TargetKind.Computer;

    public bool IsPhoneTarget => TargetKind != TargetKind.Computer;

    public string ModulesSubtitle => IsPhoneTarget
        ? "Modules available for this phone."
        : "Modules available for this computer.";

    public ModuleSelectionViewModel(ModuleRegistry registry)
    {
        foreach (var kind in new[] { TargetKind.Computer, TargetKind.AndroidDevice, TargetKind.IosDevice })
            _itemsByKind[kind] = registry.ForHost(null, kind).Select(CreateItem).ToList();
        foreach (var item in _itemsByKind[TargetKind.Computer])
            Modules.Add(item);

        MalwareOptions = new[]
        {
            new ModuleOptionItem(
                "Hash All Files", "--hash-all",
                "Hashes every readable file in the selected folders, including system folders. Can take several hours on a full disk; recommended at the lab, not on scene. Files over 500 MB are skipped and listed in the report.",
                () => HashAll, v => HashAll = v, OptionTone.Slow, neverInSelectAll: true),
        };

        if (Modules.Count == 1)
            Modules[0].IsEnabled = true;
    }

    private ModuleToggleItem CreateItem(ICollectorModule module)
    {
        var item = new ModuleToggleItem
        {
            Module = module,
            CategoryHint = module.Id switch
            {
                "mobile.ios" => "All categories are read from one encrypted backup, which turns on backup encryption on the phone. Clear all categories to record the phone identity only.",
                "mobile.android" => "OS Artefacts, Messages & Calls and Photos install the ForenSight Collector app on the phone. Nothing else is installed.",
                _ => null,
            },
            Folders = module.Id switch
            {
                "crossplatform.contentextraction" => DocumentScope,
                "crossplatform.deletedfiles" => DeletedScope,
                _ => null,
            },
        };
        foreach (var option in OptionsFor(module.Id))
            item.Options.Add(option);
        if (module.Id is "mobile.ios" or "mobile.android")
            foreach (var c in PhoneDataCategories.For(module.TargetKind))
            {
                var cat = new PhoneCategoryItem(c.Id, c.Label);
                cat.PropertyChanged += (_, _) => OnPropertyChanged(nameof(PhoneCategories));
                item.Categories.Add(cat);
            }
        item.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName != nameof(ModuleToggleItem.IsEnabled))
                return;
            OnPropertyChanged(nameof(IsValid));
            OnPropertyChanged(nameof(SelectedModules));
            OnPropertyChanged(nameof(PhoneCategories));
            OnPropertyChanged(nameof(AllVisibleSelected));
            OnPropertyChanged(nameof(SelectAllLabel));
        };
        return item;
    }

    /// <summary>Called by the shell after the Scope step: shows the modules for what is being examined.
    /// Choosing a phone ticks every phone module (there are only a few, and a phone is connected for a
    /// limited time); the computer rows keep whatever the template and the operator chose.</summary>
    public void SetTargetKind(TargetKind kind)
    {
        if (kind == TargetKind)
            return;
        TargetKind = kind;
        Modules.Clear();
        foreach (var item in _itemsByKind[kind])
        {
            Modules.Add(item);
            if (kind != TargetKind.Computer)
                item.IsEnabled = true;
        }
        RefreshGrouping();
        OnPropertyChanged(nameof(IsPhoneTarget));
        OnPropertyChanged(nameof(ModulesSubtitle));
        OnPropertyChanged(nameof(ShowUnprivilegedWarning));
        OnPropertyChanged(nameof(IsValid));
        OnPropertyChanged(nameof(SelectedModules));
        RefreshOptions();
    }

    /// <summary>Every option row this VM owns, across every module — the list to re-read after
    /// something outside a row changes a flag.</summary>
    private IEnumerable<ModuleOptionItem> AllOptions => Modules.SelectMany(m => m.Options).Concat(MalwareOptions);

    private void RefreshOptions()
    {
        foreach (var option in AllOptions)
            option.Refresh();
    }

    /// <summary>
    /// Which options belong to which module. This mirrors how the code already routes each flag —
    /// <c>--all-event-ids</c> is read by the Windows event-log collector, <c>--hash-all</c> by the
    /// file-category one — so an option is shown next to the module it actually changes rather than
    /// in a global list the operator has to map back themselves. A module absent from this switch
    /// simply has no options and renders no chevron.
    /// </summary>
    private IEnumerable<ModuleOptionItem> OptionsFor(string moduleId) => moduleId switch
    {
        "crossplatform.filecategory" => new[]
        {
            new ModuleOptionItem(
                "Find Encrypted Files", "--encryption-file-triage",
                "Lists locked drives, encrypted containers and password-protected files that need a key.",
                () => EncryptionFileTriage, v => EncryptionFileTriage = v),
        },
        "crossplatform.deletedfiles" => new[]
        {
            new ModuleOptionItem(
                "Include Windows Servicing Files", "--keep-servicing-artifacts",
                "Includes deleted Windows update files. Off by default because they can fill the results limit before any user document is listed.",
                () => KeepServicingArtifacts, v => KeepServicingArtifacts = v, onlyOn: HostOs.Windows),
            new ModuleOptionItem(
                "Include System Deletions", "--include-system-deletions",
                "Lists files removed by the operating system as well as files deleted by a user.",
                () => IncludeSystemDeletions, v => IncludeSystemDeletions = v),
            new ModuleOptionItem(
                "Scan All File System Records", "--all-filesystem-records",
                "Reads every record on the volume instead of user profiles, program installs and the volume root. Much slower; most extra records are operating system activity.",
                () => AllFilesystemRecords, v => AllFilesystemRecords = v, OptionTone.Slow,
                warning: "Reads every file record on the volume. Scan and analysis time can grow several-fold, and operating system records such as WinSxS are collected and then excluded."),
            new ModuleOptionItem(
                "Recover FileVault Snapshots", "--recover-filevault-snapshots",
                "Mounts a local Time Machine snapshot read-only to find files deleted since it was taken, only if the faster method finds nothing. Adds one temporary mount entry, removed automatically. Nothing is written to the disk.",
                () => RecoverFileVaultSnapshots, v => RecoverFileVaultSnapshots = v, onlyOn: HostOs.MacOS),
            new ModuleOptionItem(
                "Hide Deleted Files With Unknown Location", "--hide-unknown-deleted",
                "Off by default. Recovery still reads the whole volume. Hidden rows remain in the evidence.",
                () => HideUnknownLocationDeleted, v => HideUnknownLocationDeleted = v),
        },
        "windows.eventlogs" or "windows.eventlogs.lab" => new[]
        {
            new ModuleOptionItem(
                "All Event IDs", "--all-event-ids",
                "Includes the large volume of routine system events with no user account attached.",
                () => AllEventIds, v => AllEventIds = v),
        },
        "linux.artifacts" or "linux.artifacts.lab" => new[]
        {
            new ModuleOptionItem(
                "All Log Records", "--all-log-records",
                "Includes routine kernel and service entries from the system logs.",
                () => AllLogRecords, v => AllLogRecords = v),
        },
        "linux.containers" or "linux.containers.lab" => new[]
        {
            new ModuleOptionItem(
                "All Container Logs", "--all-container-logs",
                "Includes the full log output of every container, not only entries that record a user or process action.",
                () => AllContainerLogs, v => AllContainerLogs = v),
        },
        "crossplatform.carving" => new[]
        {
            new ModuleOptionItem(
                "Carve Free Space", "--carve-unallocated",
                "Searches unallocated disk space for deleted files that are not yet overwritten. Slow; recommended at the lab, not on scene.",
                () => CarveUnallocated, v => CarveUnallocated = v, OptionTone.Slow),
            new ModuleOptionItem(
                "Carve Whole Disk", "--carve-whole-disk",
                "Also searches allocated space, file slack and volume slack. Runs the carve on its own. The slowest option; it also recovers files that still exist.",
                () => CarveWholeDisk, v => CarveWholeDisk = v, OptionTone.Slow,
                warning: "Reads every cluster of the disk, including allocated space. A 250 GB disk can take several hours, and files that still exist are recovered again."),
        },
        "crossplatform.contentextraction" => new[]
        {
            new ModuleOptionItem(
                "Document Content Extraction", "--content-extraction",
                "Extracts text from documents, PDFs and images so the content is searchable. Considerably slower; recommended at the lab, not on scene.",
                () => ContentExtraction, v => ContentExtraction = v, OptionTone.Slow),
            new ModuleOptionItem(
                // Off = the CLI's --no-ocr.
                "OCR of Images and Scanned PDFs", "--no-ocr",
                "The slowest part of a Lab scan. When off, documents are still read but text in images and scanned PDFs is not.",
                () => Ocr, v => Ocr = v, OptionTone.Slow,
                isAvailable: () => IsLabMode && ContentExtraction),
        },
        "crossplatform.ramacquisition" => new[]
        {
            new ModuleOptionItem(
                "RAM Capture", "--capture-ram",
                "Saves a copy of the computer's memory, including running programs and open files that are lost at power-off. The file is very large and is written to the report folder only. A full memory image is not possible on Mac; live system activity is recorded instead.",
                () => CaptureRam, v => CaptureRam = v, OptionTone.Slow),
        },
        "crossplatform.encryption" => new[]
        {
            new ModuleOptionItem(
                "BitLocker Recovery Key Search", "--bitlocker-recovery-key",
                "Searches for saved BitLocker recovery keys that unlock a Windows drive. Windows only; skipped on Mac and Linux.",
                () => BitlockerRecoveryKey, v => BitlockerRecoveryKey = v, onlyOn: HostOs.Windows),
        },
        "crossplatform.liveioc" => new[]
        {
            new ModuleOptionItem(
                "Desktop Screenshot", "--screenshot",
                "Captures the screen at the time of the scan and saves it to the report folder.",
                () => Screenshot, v => Screenshot = v),
            new ModuleOptionItem(
                "Local Network Sweep", "--active-network-sweep",
                "Contacts other devices on the local network. The traffic leaves this computer and can be recorded by network monitoring.",
                () => ActiveNetworkSweep, v => ActiveNetworkSweep = v, OptionTone.OffHost),
            new ModuleOptionItem(
                "Reverse DNS Lookup", "--reverse-dns",
                "Sends each IP address found on this computer to a DNS server to look up its name. The request leaves this computer and the DNS server receives the addresses.",
                () => ReverseDns, v => ReverseDns = v, OptionTone.OffHost),
            new ModuleOptionItem(
                "External IP Lookup", "--external-ip",
                "Contacts an internet service to find this computer's public IP address. The request leaves this computer.",
                () => ExternalIp, v => ExternalIp = v, OptionTone.OffHost),
        },
        "crossplatform.osmetrics" => new[]
        {
            new ModuleOptionItem(
                "Saved Wi-Fi Passwords", "--wifi-passwords",
                "Reads the stored Wi-Fi passwords and includes them in the report. Network names, security type and last-joined time are always collected. Requires administrator rights.",
                () => WifiPasswords, v => WifiPasswords = v),
        },
        _ => Array.Empty<ModuleOptionItem>(),
    };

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
            CarveWholeDisk = false;
            MalwareDetection = false;
        }

        // The option rows are a view onto these properties, so anything that changes a flag from
        // outside a row has to tell the rows to re-read it — otherwise a checkbox keeps showing the
        // value it had before the mode flipped.
        RefreshOptions();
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
        // Templates may drive the newly-reachable flags too; absent keys stay false, so a template
        // written before these existed behaves exactly as it did.
        AllEventIds = template.Flag("allEventIds");
        AllLogRecords = template.Flag("allLogRecords");
        AllContainerLogs = template.Flag("allContainerLogs");
        KeepServicingArtifacts = template.Flag("keepServicingArtifacts");
        IncludeSystemDeletions = template.Flag("includeSystemDeletions");
        HideUnknownLocationDeleted = template.Flag("hideUnknownLocationDeleted");
        AllFilesystemRecords = template.Flag("allFilesystemRecords");
        CarveWholeDisk = IsLabMode && template.Flag("carveWholeDisk");
        Screenshot = template.Flag("screenshot");
        // The three off-host flags are deliberately NOT template-driven. A template is a saved
        // preset; network traffic leaving a seized machine is a decision an operator makes in front
        // of it, knowingly, every time.
        RefreshOptions();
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
        Ocr = true;
        RecoverFileVaultSnapshots = false;
        SaveSearchIndex = IndexLicenceBound = false;
        IndexPassphrase = "";
        AllEventIds = AllLogRecords = AllContainerLogs = AllFilesystemRecords = false;
        KeepServicingArtifacts = IncludeSystemDeletions = CarveWholeDisk = false;
        HideUnknownLocationDeleted = false;
        StaleAfterDays = "";
        ReportFactCap = "";
        Screenshot = ActiveNetworkSweep = ReverseDns = ExternalIp = false;
        MalwareDetection = false;
        foreach (var m in _itemsByKind.Values.SelectMany(l => l))
            foreach (var c in m.Categories)
                c.IsOn = true;
        foreach (var m in Modules)
            m.IsExpanded = false;
        RefreshOptions();
    }
}
