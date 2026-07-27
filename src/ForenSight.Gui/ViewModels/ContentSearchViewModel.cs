using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Modules.Licensing;
using ForenSight.Modules.Search;

namespace ForenSight.Gui.ViewModels;

/// <summary>One module-id checkbox in the Q2 scope facet — self-populated from
/// <see cref="ContentIndexSession.AvailableModules"/> (<c>SELECT DISTINCT module_id</c>), never a
/// hardcoded module/OS list.</summary>
public sealed partial class ModuleFacetItem : ObservableObject
{
    public required string ModuleId { get; init; }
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

    /// <summary>Short pill label from the core's staleness CATEGORY ("Unchanged"/"Changed"/"Unknown").
    /// The full plain-English line is <see cref="StalenessMessage"/> (§6 Q8) — surfaced for a future
    /// detail/tooltip; the pill stays short.</summary>
    public string StalenessLabel => Hit.Staleness == StalenessResolver.Unknown ? "Not checked" : Hit.Staleness;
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
/// same refusal-is-loud discipline (Q8), same provenance stamp, same "staleness not checked, no current
/// evidence in this session" posture, same BM25/snippet/paging shape (Q4/Q5).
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

    /// <summary>Fixed text once open — this screen has no live scan to compare against, so staleness
    /// is honestly "not checked" here (mirrors the CLI `search` verb's identical banner).</summary>
    [ObservableProperty] private string? _currencyBanner;

    public ObservableCollection<string> Disclosures { get; } = new();
    public ObservableCollection<string> ProvenanceLines { get; } = new();
    public ObservableCollection<ModuleFacetItem> ModuleFacets { get; } = new();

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
        Hits.Clear();
        CurrencyBanner = null;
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
                    ModuleFacets.Add(new ModuleFacetItem { ModuleId = m });

                CurrencyBanner = "STALENESS NOT CHECKED — no current evidence is available in this " +
                    "\"open a saved index\" session; hits reflect the evidence exactly as it was AT INDEX BUILD TIME.";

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
        CurrencyBanner = null;
        InvalidQueryMessage = null;
        Offset = 0;
        Disclosures.Clear();
        ProvenanceLines.Clear();
        ModuleFacets.Clear();
        Hits.Clear();
        OnPropertyChanged(nameof(PageLabel));
        NextPageCommand.NotifyCanExecuteChanged();
        PrevPageCommand.NotifyCanExecuteChanged();
    }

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

        var scope = ModuleFacets.Where(m => m.IsChecked).Select(m => m.ModuleId).ToArray();
        var limit = Limit;
        var offset = Offset;

        IsSearching = true;
        try
        {
            // Search() is synchronous CPU/IO work over SQLite FTS5 — offload it so a large index
            // (Q10: up to a disclosed soft cap) never freezes the UI thread.
            // subArtifactScope null = all sub-artifacts for now; the hierarchical module→sub-artifact
            // facet + severity badge + verify-flow are the pending desktop-gui enhancement round.
            var response = await Task.Run(() => session.Search(query, scope, null, limit, offset), token);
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
            // superseded by a newer search/page request — nothing to show.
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
