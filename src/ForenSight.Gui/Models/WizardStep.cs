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

/// <summary>Which top-level sidebar section the content area is showing (UI.md §4).</summary>
public enum AppSection
{
    Scan,
    Licensing,
    Updates,
    Settings,
}
