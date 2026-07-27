using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Modules.Licensing;
using ForenSight.Modules.Search;

namespace ForenSight.Gui.ViewModels;

/// <summary>One checkbox in a self-populating scope facet — reused for BOTH the Q2 module facet and the
/// hierarchical sub-artifact facet (structurally identical: a label + a checked state), so there's one
/// item type instead of two near-duplicates.</summary>
public sealed partial class FacetItem : ObservableObject
{
    public required string Value { get; init; }
    [ObservableProperty] private bool _isChecked;
}

/// <summary>One BM25-ranked <see cref="SearchHit"/>, reshaped for binding. Never exposes the full
/// document body (Q5) — only the bounded <c>snippet()</c> text the core already returned.</summary>
public sealed class SearchHitItem
{
    public required SearchHit Hit { get; init; }

    public string ModuleLabel => string.IsNullOrEmpty(Hit.SubArtifact)
        ? Hit.ModuleId ?? "(unknown module)"
        : $"{Hit.ModuleId} / {Hit.SubArtifact}";

    public string? SourcePath => Hit.SourcePath;

    /// <summary>Extraction-provenance badge (parsed vs OCR'd, OCR confidence, truncated) — same fields
    /// the CLI's `search` verb prints, reshaped as one line for the GUI card.</summary>
    public string ProvenanceBadge
    {
        get
        {
            if (Hit.ExtractionMethod is null)
                return "extraction method: unknown";
            var isOcr = Hit.ExtractionMethod.Contains("ocr", StringComparison.OrdinalIgnoreCase);
            var badge = isOcr ? $"OCR'd via {Hit.ExtractionMethod}" : $"parsed via {Hit.ExtractionMethod}";
            if (!string.IsNullOrEmpty(Hit.OcrConfidence))
                badge += $" (confidence {Hit.OcrConfidence})";
            if (string.Equals(Hit.Truncated, "True", StringComparison.OrdinalIgnoreCase))
                badge += " — TRUNCATED";
            return badge;
        }
    }

    /// <summary>The stored severity FROZEN into the index at scan time (Fact.Severity, not a live
    /// judgment) — mapped onto UI.md's four fixed tiers. Null when the fact type was never scored, in
    /// which case no badge renders (<see cref="HasSeverity"/>).</summary>
    private (string? Tier, string? Label) Severity => SeverityTier.Map(Hit.Severity);
    public string? SeverityLabel => Severity.Label;
    public bool HasSeverity => SeverityLabel is not null;
    public bool IsSeverityLow => Severity.Tier == "low";
    public bool IsSeverityMedium => Severity.Tier == "medium";
    public bool IsSeverityHigh => Severity.Tier == "high";
    public bool IsSeverityCritical => Severity.Tier == "critical";

    /// <summary>Short, calm pill text — never the bare word "Unknown". Before the operator verifies
    /// against evidence, every hit is honestly "Not yet verified" (informative, not alarming); after a
    /// verify pass, the core's real category drives a plain result. The core's full plain-English
    /// <see cref="StalenessMessage"/> (§6 Q8) is kept for a tooltip, not lost.</summary>
    public string StalenessLabel => Hit.Staleness switch
    {
        StalenessResolver.Unchanged => "Unchanged since indexing",
        StalenessResolver.Changed => "⚠ Changed after indexing",
        _ => "Not yet verified",
    };
    public string StalenessMessage => Hit.StalenessMessage;
    public bool IsFresh => Hit.Staleness == StalenessResolver.Unchanged;
    public bool IsStale => Hit.Staleness == StalenessResolver.Changed;

    public IReadOnlyList<SnippetSegment> SnippetSegments => SnippetHighlighter.Parse(Hit.Snippet);
}

/// <summary>
/// Gateway #10 (docs/gateways/content-search-index.md §6 Q11) GUI search screen — the "open a saved
/// content-index.fts.db and search it, with NO scan running" application mode. A thin shell over
/// <see cref="ContentIndexSession"/>: every decrypt/verify/query/staleness decision is made by the core,
/// this VM only marshals inputs in and results out. Mirrors the CLI `search` verb's behaviour exactly —
/// same refusal-is-loud discipline (Q8), same provenance stamp, same BM25/snippet/paging shape (Q4/Q5),
/// and the same `--evidence-root` re-hash semantics for staleness (via the shared
/// <see cref="ContentIndexSession.EvidenceHashLookup"/>).
/// </summary>
public sealed partial class ContentSearchViewModel : ViewModelBase
{
    private ContentIndexSession? _session;
    private CancellationTokenSource? _openCts;
    private CancellationTokenSource? _searchCts;

    // ---- open-index inputs ----------------------------------------------------------------
    [ObservableProperty] private string _indexPath = "";
    [ObservableProperty] private string _passphrase = "";
    [ObservableProperty] private bool _useLicenseBoundKey;
    [ObservableProperty] private string _licensePath = System.IO.Path.Combine(AppContext.BaseDirectory, "license.forensight");

    [ObservableProperty] private bool _isOpening;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RunSearchCommand))]
    private bool _isOpen;

    /// <summary>Never a silent failure (Q8): a tampered/unverifiable/wrong-key index sets this and
    /// <see cref="IsOpen"/> stays false.</summary>
    [ObservableProperty] private string? _refusalReason;

    public ObservableCollection<string> Disclosures { get; } = new();
    public ObservableCollection<string> ProvenanceLines { get; } = new();

    // Q2 hierarchical facet: modules self-populate from the index; sub-artifacts re-populate scoped to
    // whichever modules are checked (empty selection = every sub-artifact in the index).
    public ObservableCollection<FacetItem> ModuleFacets { get; } = new();
    public ObservableCollection<FacetItem> SubArtifactFacets { get; } = new();

    // ---- evidence-root verify flow (replaces the old flat "Unknown" staleness banner) --------------
    [ObservableProperty]
    private string? _evidenceRoot;

    public bool IsEvidenceConnected => EvidenceRoot is not null;
    public string EvidenceConnectedLabel => $"Evidence connected: {EvidenceRoot}";

    partial void OnEvidenceRootChanged(string? value)
    {
        OnPropertyChanged(nameof(IsEvidenceConnected));
        OnPropertyChanged(nameof(EvidenceConnectedLabel));
    }

    // ---- query ------------------------------------------------------------------------------
    [ObservableProperty] private string _query = "";
    [ObservableProperty] private bool _isSearching;
    [ObservableProperty] private string? _invalidQueryMessage;
    [ObservableProperty] private int _limit = 20;
    [ObservableProperty] private int _offset;

    public ObservableCollection<SearchHitItem> Hits { get; } = new();

    public string PageLabel => Hits.Count == 0
        ? "No hits"
        : $"Hits {Offset + 1}–{Offset + Hits.Count} (page size {Limit})";

    // ---- open / close -------------------------------------------------------------------------

    [RelayCommand]
    private async Task OpenIndexAsync()
    {
        _openCts?.Cancel();
        var cts = new CancellationTokenSource();
        _openCts = cts;
        var token = cts.Token;

        RefusalReason = null;
        Disclosures.Clear();
        ProvenanceLines.Clear();
        ModuleFacets.Clear();
        SubArtifactFacets.Clear();
        Hits.Clear();
        EvidenceRoot = null;
        InvalidQueryMessage = null;
        Offset = 0;

        var indexPath = IndexPath.Trim();
        if (string.IsNullOrWhiteSpace(indexPath))
        {
            RefusalReason = "Choose a content-index.fts.db file first.";
            return;
        }

        var passphrase = UseLicenseBoundKey ? null : Passphrase;
        var licensePath = UseLicenseBoundKey ? LicensePath.Trim() : null;

        IsOpening = true;
        try
        {
            var outcome = await Task.Run(() => OpenCoreAsync(indexPath, passphrase, licensePath, token), token);
            if (token.IsCancellationRequested)
                return;

            Dispatcher.UIThread.Post(() =>
            {
                foreach (var d in outcome.Disclosures)
                    Disclosures.Add(d);

                if (outcome.Session is null)
                {
                    RefusalReason = outcome.RefusalReason ?? "Index refused for an unknown reason.";
                    IsOpen = false;
                    IsOpening = false;
                    return;
                }

                _session = outcome.Session;
                foreach (var kv in _session.ProvenanceStamp.OrderBy(k => k.Key, StringComparer.Ordinal))
                    ProvenanceLines.Add($"{kv.Key}: {kv.Value}");
                ProvenanceLines.Add($"indexed modules: {string.Join(", ", _session.AvailableModules)}");

                foreach (var m in _session.AvailableModules)
                {
                    var item = new FacetItem { Value = m };
                    item.PropertyChanged += OnModuleFacetChanged;
                    ModuleFacets.Add(item);
                }
                RefreshSubArtifactFacets(); // initial population: no module checked yet = every sub-artifact

                IsOpen = true;
                IsOpening = false;
            });
        }
        catch (Exception ex)
        {
            Dispatcher.UIThread.Post(() =>
            {
                RefusalReason = $"{ex.GetType().Name}: {ex.Message}";
                IsOpen = false;
                IsOpening = false;
            });
        }
    }

    private sealed record OpenOutcome(ContentIndexSession? Session, string? RefusalReason, IReadOnlyList<string> Disclosures);

    /// <summary>The actual open+decrypt+verify — identical call shape to the CLI `search` verb
    /// (Cli/Program.cs): derive the licence-bound key first if requested, then
    /// <see cref="ContentIndexSession.OpenAsync"/> does all decrypt/verify/refusal logic.</summary>
    private static async Task<OpenOutcome> OpenCoreAsync(
        string indexPath, string? passphrase, string? licensePath, CancellationToken ct)
    {
        var footprint = new FootprintLog();
        byte[]? licenceKey = null;
        if (licensePath is not null)
        {
            var (key, decision) = await LicenseService.DeriveIndexKeyAsync(licensePath, footprint, ct);
            if (key is null)
                return new OpenOutcome(null, $"LICENCE REFUSED [{decision.Status}]: {decision.FailureReason}", Array.Empty<string>());
            licenceKey = key;
        }

        var opened = await ContentIndexSession.OpenAsync(indexPath, passphrase, licenceKey, footprint, ct);
        return new OpenOutcome(opened.Session, opened.RefusalReason, opened.Disclosures);
    }

    [RelayCommand]
    private void CloseIndex()
    {
        _searchCts?.Cancel();
        _session?.Dispose();
        _session = null;

        IsOpen = false;
        RefusalReason = null;
        EvidenceRoot = null;
        InvalidQueryMessage = null;
        Offset = 0;
        Disclosures.Clear();
        ProvenanceLines.Clear();
        foreach (var item in ModuleFacets)
            item.PropertyChanged -= OnModuleFacetChanged;
        ModuleFacets.Clear();
        SubArtifactFacets.Clear();
        Hits.Clear();
        OnPropertyChanged(nameof(PageLabel));
        NextPageCommand.NotifyCanExecuteChanged();
        PrevPageCommand.NotifyCanExecuteChanged();
    }

    // ---- Q2 hierarchical facet ------------------------------------------------------------------

    private void OnModuleFacetChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(FacetItem.IsChecked))
            RefreshSubArtifactFacets();
    }

    /// <summary>Re-populate the sub-artifact facet, scoped to whichever modules are checked (empty
    /// selection = every sub-artifact in the index — <c>SubArtifactsForModules</c>'s own "no scope"
    /// rule). Self-populating from the index, never a hardcoded list. Rebuilding on every module-facet
    /// change is the simplest correct behaviour; it does mean a sub-artifact check resets when the
    /// module scope changes, which is an acceptable v1 rough edge, not a correctness issue.</summary>
    private void RefreshSubArtifactFacets()
    {
        SubArtifactFacets.Clear();
        if (_session is null)
            return;

        var selectedModules = ModuleFacets.Where(m => m.IsChecked).Select(m => m.Value).ToArray();
        foreach (var sa in _session.SubArtifactsForModules(selectedModules))
            SubArtifactFacets.Add(new FacetItem { Value = sa });
    }

    // ---- evidence-root verify flow --------------------------------------------------------------

    /// <summary>Called from the view's folder-picker code-behind once the operator chooses (or changes)
    /// the evidence root. Re-runs the CURRENT query with a live hash lookup wired in — every hit's pill
    /// updates in place, exactly like a normal search re-run.</summary>
    public async Task VerifyAgainstEvidenceAsync(string root)
    {
        EvidenceRoot = root;
        await SearchInternalAsync();
    }

    /// <summary>Builds the <c>currentHashLookup</c> the core's <see cref="ContentIndexSession.Search"/>
    /// takes — null when evidence isn't connected (staleness stays honestly "not yet verified"), else the
    /// SAME shared resolve+hash helper the CLI's <c>--evidence-root</c> path uses
    /// (<see cref="ContentIndexSession.EvidenceHashLookup"/>), so GUI and CLI verify identically.</summary>
    private Func<string, string?>? BuildHashLookup()
        => EvidenceRoot is null ? null : ContentIndexSession.EvidenceHashLookup(EvidenceRoot);

    // ---- search / page ------------------------------------------------------------------------

    [RelayCommand(CanExecute = nameof(IsOpen))]
    private async Task RunSearchAsync()
    {
        Offset = 0;
        await SearchInternalAsync();
    }

    private bool CanGoNextPage => IsOpen && Hits.Count >= Limit;
    private bool CanGoPrevPage => IsOpen && Offset > 0;

    [RelayCommand(CanExecute = nameof(CanGoNextPage))]
    private async Task NextPageAsync()
    {
        Offset += Limit;
        await SearchInternalAsync();
    }

    [RelayCommand(CanExecute = nameof(CanGoPrevPage))]
    private async Task PrevPageAsync()
    {
        Offset = Math.Max(0, Offset - Limit);
        await SearchInternalAsync();
    }

    private async Task SearchInternalAsync()
    {
        var session = _session;
        if (session is null)
            return;

        _searchCts?.Cancel();
        var cts = new CancellationTokenSource();
        _searchCts = cts;
        var token = cts.Token;

        var query = Query.Trim();
        if (query.Length == 0)
        {
            Hits.Clear();
            InvalidQueryMessage = null;
            RefreshPaging();
            return;
        }

        var moduleScope = ModuleFacets.Where(m => m.IsChecked).Select(m => m.Value).ToArray();
        var subArtifactScope = SubArtifactFacets.Where(s => s.IsChecked).Select(s => s.Value).ToArray();
        var limit = Limit;
        var offset = Offset;
        var hashLookup = BuildHashLookup(); // null unless the evidence root is connected

        IsSearching = true;
        try
        {
            // Search() (and, when connected, the per-hit re-hash) is synchronous CPU/IO work — offload it
            // so a large index (Q10) or a slow evidence drive never freezes the UI thread.
            var response = await Task.Run(
                () => session.Search(query, moduleScope, subArtifactScope, limit, offset, hashLookup), token);
            if (token.IsCancellationRequested)
                return;

            Dispatcher.UIThread.Post(() =>
            {
                Hits.Clear();
                if (!response.Ok)
                {
                    // Never a crash on a malformed MATCH (Q4) — the core already caught it; just
                    // surface its friendly message.
                    InvalidQueryMessage = response.InvalidQueryMessage;
                }
                else
                {
                    InvalidQueryMessage = null;
                    foreach (var h in response.Hits)
                        Hits.Add(new SearchHitItem { Hit = h });
                }
                IsSearching = false;
                RefreshPaging();
            });
        }
        catch (OperationCanceledException)
        {
            // superseded by a newer search/page/verify request — nothing to show.
        }
        catch (Exception ex)
        {
            Dispatcher.UIThread.Post(() =>
            {
                InvalidQueryMessage = $"{ex.GetType().Name}: {ex.Message}";
                IsSearching = false;
                RefreshPaging();
            });
        }
    }

    private void RefreshPaging()
    {
        OnPropertyChanged(nameof(PageLabel));
        NextPageCommand.NotifyCanExecuteChanged();
        PrevPageCommand.NotifyCanExecuteChanged();
    }

    /// <summary>Called once, from the shell, on window close — the ephemeral scratch decrypt copy
    /// (§7) must be wiped even if the operator never clicks "Close index".</summary>
    public void Shutdown() => CloseIndex();
}
