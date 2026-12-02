using System.Collections.Concurrent;
using System.Globalization;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile;

/// <summary>
/// Phone screenshot text: OCR over the screenshots a phone module has already located, shared by the iPhone and Android modules.
/// One "Screenshot Text" row per screenshot that yielded text; the seed-phrase and PII analyzers read <c>ocr_text</c> like any other field.
/// </summary>
internal static class ScreenshotOcr
{
    public const string SubArtifact = "Screenshot Text";

    /// <summary>A screenshot copy readable on this computer, with what the phone's own database says about it.</summary>
    internal sealed record Shot(string LocalFile, string FileName, string Path, string? TakenUtc, string Source);

    /// <summary>The OCR call, replaceable so a test does not need the tesseract binary.</summary>
    internal static Func<string, string, CollectionContext, CancellationToken, Task<OcrSidecarRunner.OcrResult>> Runner { get; set; } =
        (module, file, context, ct) => OcrSidecarRunner.OcrImageAsync(module, file, context, context.NewScratchPath("screenshot-ocr"), ct);

    /// <summary>The longest one screenshot may take, including tesseract's own start-up.</summary>
    internal static TimeSpan PerImageBudget { get; set; } = TimeSpan.FromSeconds(90);

    /// <summary>Why the step is off, or null when it should run: Lab Mode turns it on, Live needs <c>--ocr-screenshots</c>, <c>--no-ocr</c> always wins.</summary>
    public static string? WhyOff(CollectionContext context) =>
        !context.OcrEnabled ? "OCR was turned off with --no-ocr"
        : !(context.OcrScreenshotsOptIn || context.LabMode) ? "not selected (Live Triage reads screenshot text only with --ocr-screenshots; Lab Mode reads it by default)"
        : null;

    /// <summary>OCRs every shot (parallel, capped by the scan's worker setting) and returns the rows plus one Scan Activity Log line. Never throws except on cancellation.</summary>
    public static async Task<(List<Fact> Rows, string Line)> RunAsync(string moduleId, string label, CollectionContext context,
        IReadOnlyList<Shot> shots, int notAvailable, string notAvailableWhy, int failedToCopy, CancellationToken ct)
    {
        var rows = new ConcurrentBag<Fact>();
        long read = 0, failed = 0, noText = 0;
        var toolMissing = 0;
        var workers = Math.Max(1, context.CapWorkers(Math.Min(Math.Max(shots.Count, 1), Environment.ProcessorCount)));
        var engine = $"Tesseract OCR (bundled sidecar), languages {OcrSidecarRunner.OcrLanguages(context)}";
        await Parallel.ForEachAsync(shots, new ParallelOptions { MaxDegreeOfParallelism = workers, CancellationToken = ct }, async (shot, token) =>
        {
            OcrSidecarRunner.OcrResult result;
            try
            {
                using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
                budget.CancelAfter(PerImageBudget);
                result = await Runner(moduleId, shot.LocalFile, context, budget.Token);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !token.IsCancellationRequested)
            {
                Interlocked.Increment(ref failed);
                return;
            }
            if (result.Error is not null)
            {
                Interlocked.Increment(ref failed);
                if (result.Error.Contains("not provisioned", StringComparison.Ordinal))
                    Interlocked.Exchange(ref toolMissing, 1);
                return;
            }
            Interlocked.Increment(ref read);
            var text = (result.Text ?? "").Replace("\r\n", "\n").Trim();
            if (!text.Any(char.IsLetterOrDigit))
            {
                Interlocked.Increment(ref noText);
                return;
            }
            var sha = await ContentIdentity.For(context).Sha256Async(shot.LocalFile, token);
            if (sha is not null) PhoneCopyLedger.Register(sha, shot.LocalFile, PhoneCopyLedger.ScreenshotsFolder, shot.FileName);
            rows.Add(PhoneFacts.Make(moduleId, SubArtifact, new Dictionary<string, string?>
            {
                ["file_name"] = shot.FileName,
                ["path"] = shot.Path,
                ["taken_utc"] = shot.TakenUtc,
                ["ocr_text"] = text,
                ["ocr_engine"] = engine,
                ["ocr_confidence"] = result.Confidence is { } c ? c.ToString("0", CultureInfo.InvariantCulture) + "%" : null,
                ["ocr_truncated"] = result.Truncated ? "true" : null,
                ["sha256"] = sha,
                ["source"] = shot.Source,
            }));
        });
        var ordered = rows.OrderByDescending(f => f.Fields.GetValueOrDefault("taken_utc") ?? "").ThenBy(f => f.Fields.GetValueOrDefault("path"), StringComparer.Ordinal).ToList();
        var found = shots.Count + notAvailable + failedToCopy;
        var line = $"{label}: Screenshot Text — {found:N0} screenshot{(found == 1 ? "" : "s")} found; {read:N0} read with OCR, {ordered.Count:N0} held text (one row each) and {noText:N0} held none; " +
            $"{notAvailable:N0} not read because {notAvailableWhy}; {failed + failedToCopy:N0} could not be read ({failedToCopy:N0} could not be copied, {failed:N0} failed in the OCR tool or ran past {PerImageBudget.TotalSeconds:0} seconds, " +
            "for example a format the tool cannot open). Screenshots were read from copies in this run's scratch folder and hashed once with SHA-256. After analysis, the copy of a screenshot whose text held keys, secrets or keyword matches is kept in phone/screenshots/; every other copy is deleted (deleted, not overwritten; see the retention line)." +
            (toolMissing == 1 ? " The OCR tool is not on the sidecar, so no screenshot could be read for text." : "") +
            " The text is searched for seed phrases and other sensitive values by the analyzers; OCR can misread characters, so a phrase that fails its checksum is still shown, marked unvalidated.";
        return (ordered, line);
    }
}
