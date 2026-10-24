namespace ForenSight.Gui.Models;

/// <summary>The five UI.md §9 scan-wizard screens, in order.</summary>
public enum WizardStep
{
    Template = 0,
    Scope = 1,
    Modules = 2,
    LiveScan = 3,
    Result = 4,
}

/// <summary>Which top-level sidebar section the content area is showing (UI.md §4). <c>Search</c> is
/// Gateway #10's new "open a saved index and search it" application mode — it is NOT a wizard step
/// (no scan is running), so it sits beside Scan/Licensing rather than inside the wizard's WizardStep
/// enum above.</summary>
public enum AppSection
{
    Scan,
    Licensing,
    Search,
    Updates,
    Settings,
}
