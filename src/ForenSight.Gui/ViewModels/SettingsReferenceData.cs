using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Modules.Analyzers;

namespace ForenSight.Gui.ViewModels;

/// <summary>One reference-data file as the Reference Data card lists it.</summary>
public sealed record ReferenceListRow(string Name, string Kind, string CountText, string StatusText, bool WillLoad);

// The Reference Data card: what the scan will load from the sidecar folder, and keyword edits written back to it.
public sealed partial class SettingsViewModel
{
    public const string NewListLabel = "New List";

    /// <summary>The volumes picked for scanning, so an edit never lands on an examined volume.</summary>
    public Func<IReadOnlyList<string>> ScannedRoots { get; set; } = () => Array.Empty<string>();

    public ObservableCollection<ReferenceListRow> ReferenceLists { get; } = new();
    public ObservableCollection<string> KeywordListChoices { get; } = new();
    public ObservableCollection<string> SelectedKeywords { get; } = new();

    public bool HasReferenceLists => ReferenceLists.Count > 0;
    public bool HasNoReferenceData => ReferenceLists.Count == 0;
    public bool SidecarFolderExists => Directory.Exists(ResolvedSidecar);
    public bool IsNewList => SelectedKeywordList == NewListLabel;
    public bool HasReferenceMessage => !string.IsNullOrEmpty(ReferenceMessage);

    [ObservableProperty] [NotifyPropertyChangedFor(nameof(IsNewList))] private string? _selectedKeywordList;
    [ObservableProperty] private string _newListName = "";
    [ObservableProperty] private string _newKeyword = "";
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(HasReferenceMessage))] private string? _referenceMessage;

    partial void OnSelectedKeywordListChanged(string? value) => LoadSelectedKeywords();

    /// <summary>Re-reads the folder; called when the page opens and after every edit.</summary>
    public void RefreshReference()
    {
        var lists = ReferenceData.List(ResolvedSidecar);
        ReferenceLists.Clear();
        foreach (var l in lists)
            ReferenceLists.Add(new ReferenceListRow(l.Name, l.Kind, l.Count.ToString("N0"), l.WillLoad ? "Will Load" : "Not Loaded", l.WillLoad));

        var keep = SelectedKeywordList;
        KeywordListChoices.Clear();
        foreach (var l in lists.Where(l => l.Kind == "Keywords"))
            KeywordListChoices.Add(l.FileName);
        KeywordListChoices.Add(NewListLabel);
        SelectedKeywordList = keep is not null && keep != NewListLabel && KeywordListChoices.Contains(keep) ? keep : KeywordListChoices[0];

        OnPropertyChanged(nameof(HasReferenceLists));
        OnPropertyChanged(nameof(HasNoReferenceData));
        OnPropertyChanged(nameof(SidecarFolderExists));
        OpenSidecarFolderCommand.NotifyCanExecuteChanged();
        LoadSelectedKeywords();
    }

    private void LoadSelectedKeywords()
    {
        SelectedKeywords.Clear();
        if (SelectedKeywordList is null || IsNewList) return;
        foreach (var k in ReferenceData.ReadKeywords(ResolvedSidecar, SelectedKeywordList))
            SelectedKeywords.Add(k);
    }

    // Edits go to the tool medium only; a folder inside a scanned volume is refused.
    private bool Refuse(string path)
    {
        if (!ReferenceData.IsOnScannedVolume(path, ScannedRoots())) return false;
        ReferenceMessage = "Unable to edit reference data. The folder is on a volume selected for scanning.";
        return true;
    }

    [RelayCommand]
    private void AddKeyword()
    {
        var target = IsNewList ? NewListName : SelectedKeywordList;
        var (ok, message) = ReferenceData.AddKeyword(ResolvedSidecar, target ?? "", NewKeyword, ScannedRoots());
        ReferenceMessage = message;
        if (!ok) return;
        var file = IsNewList ? NewListName.Trim() + ".txt" : SelectedKeywordList;
        if (file is not null && !KeywordListChoices.Contains(file) && KeywordListChoices.FirstOrDefault(c => c.Equals(file, StringComparison.OrdinalIgnoreCase)) is { } same) file = same;
        NewKeyword = "";
        NewListName = "";
        SelectedKeywordList = file;
        RefreshReference();
    }

    [RelayCommand]
    private void RemoveKeyword(string keyword)
    {
        if (SelectedKeywordList is null || IsNewList) return;
        ReferenceMessage = ReferenceData.RemoveKeyword(ResolvedSidecar, SelectedKeywordList, keyword, ScannedRoots()).Message;
        RefreshReference();
    }

    private bool CanOpenSidecarFolder() => SidecarFolderExists;

    [RelayCommand(CanExecute = nameof(CanOpenSidecarFolder))]
    private void OpenSidecarFolder()
    {
        try { ResultHandoffViewModel.OpenAsOperator(ResolvedSidecar); }
        catch (Exception ex) { ReferenceMessage = $"Unable to open the folder. {ex.Message}"; }
    }

    [RelayCommand]
    private void CreateSidecarFolder()
    {
        var keywords = Path.Combine(SidecarPath ?? Path.Combine(ToolBundle.Root, "sidecar"), "keywords");
        if (Refuse(keywords)) return;
        try { Directory.CreateDirectory(keywords); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { ReferenceMessage = $"Unable to create the folder. {ex.Message}"; return; }
        OnPropertyChanged(nameof(ResolvedSidecar));
        RefreshReference();
    }
}
