using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Tier-2 native OCR (docs/gateways/doc-ocr-content-extraction.md §6 Q3/Q4/Q5, LOCKED): a bundled
/// per-OS <c>tesseract</c> CLI on the USB sidecar, invoked via argument-array <see cref="ProcessRunner"/>
/// (never P/Invoke — Option B's in-process libtesseract/pdfium was REJECTED on hostile-file
/// process-isolation grounds, the same reasoning Gateway #4 §4A used to pick the YARA CLI over
/// in-process libyara). Runs ONLY on the residue Tier 1 can't resolve: standalone raster images,
/// and PDFs whose managed (PdfPig) text extraction came back empty (image-only/scanned).
///
/// Absent binary/tessdata is a normal, expected, footprint-logged skip — never a throw (§4
/// runtime-shape gating applied to sidecar provisioning, same posture as YaraRunner/
/// MemoryAcquirerRunner). Every sidecar binary is hashed + footprint-logged BEFORE it is ever
/// exec'd (Gateway #7 M1 discipline).
/// </summary>
internal static class OcrSidecarRunner
{
    // Per-INVOCATION OCR time budget — a pathological image can pin a core; ProcessRunner kills
    // the child tree on timeout, so this is the real DoS backstop for one tesseract/rasterize spawn.
    private static readonly TimeSpan OcrTimeBudget = TimeSpan.FromSeconds(60);

    // Per-FILE aggregate OCR deadline (§6 Q8 "OCR per-file time budget", the actual cap this bounds
    // — OcrTimeBudget above only bounds ONE child spawn; a 20-page scanned PDF spawning tesseract
    // once per page could otherwise legitimately run ~20x OcrTimeBudget before any page-level
    // timeout ever fires). Generous headroom over one invocation's budget for a multi-page file.
    private static readonly TimeSpan AggregateOcrDeadlinePerFile = TimeSpan.FromSeconds(180);

    // Max PDF pages rasterized+OCR'd per file (§6 Q8) — bounds worst-case OCR wall-clock on a
    // huge scanned PDF; pages beyond this are disclosed as not-scanned, never silently dropped.
    public const int MaxOcrPagesPerPdf = 20;

    public static string TesseractBinaryPath(CollectionContext context) =>
        Path.Combine(context.SidecarBaseDirectory, "ocr", OperatingSystem.IsWindows() ? "tesseract.exe" : "tesseract");

    public static string TessdataDir(CollectionContext context) =>
        Path.Combine(context.SidecarBaseDirectory, "ocr", "tessdata");

    // ponytail: the pdfium sample CLI ("pdfium_test", from the bblanchon/pdfium-binaries project,
    // BSD-3 same as pdfium itself — poppler/pdftoppm REJECTED for its GPL copyleft, §6 Q5) is the
    // assumed rasterizer shape. This dev host has no such binary provisioned (verified: no
    // pdftoppm/pdftocairo/mutool/qpdf on this Mac either), so the exact CLI argument contract below
    // is UNVERIFIED against a real binary — documented honestly rather than pretended-tested.
    // Upgrade path: once a real pdfium_test (or equivalent) ships on the sidecar, confirm/adjust
    // the arg shape against it.
    public static string RasterizerBinaryPath(CollectionContext context) =>
        Path.Combine(context.SidecarBaseDirectory, "ocr", OperatingSystem.IsWindows() ? "pdfium_test.exe" : "pdfium_test");

    public readonly record struct OcrResult(string? Text, double? Confidence, bool Truncated, string? Error);

    /// <summary>OCRs one standalone raster image (PNG/JPG/TIFF/BMP) via the sidecar tesseract CLI.
    /// Returns a degraded (Error-set) result if tesseract/tessdata are not provisioned — never
    /// throws, never fakes a transcription.</summary>
    public static async Task<OcrResult> OcrImageAsync(string moduleId, string imagePath, CollectionContext context, CancellationToken ct)
    {
        var binary = TesseractBinaryPath(context);
        var tessdata = TessdataDir(context);
        if (!File.Exists(binary) || !Directory.Exists(tessdata))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: OCR SKIPPED for '{imagePath}' — the vendored tesseract acquirer " +
                $"('{binary}') or tessdata ('{tessdata}') is not provisioned on the USB sidecar. Lab-side " +
                "provisioning (§17), out of this build's scope — an absent OCR sidecar is a normal shape, " +
                "not a failure; no transcription was fabricated.");
            return new OcrResult(null, null, false, "tesseract/tessdata not provisioned on sidecar");
        }

        DiscloseBinaryOnce(moduleId, "tesseract", binary, context);

        // Gateway #4 §6 L2 hardening: a candidate path starting with '-' must never be misread as
        // an option by the child's OWN argument parser (ArgumentList already rules out shell
        // injection; this is about the CHILD tool's parsing, a separate concern). Verified against
        // the real tesseract 5.5.1 binary that it does NOT honor a literal "--" end-of-options
        // marker (it tries to open "--" itself as the input file and fails) — so the actual fix is
        // Path.GetFullPath(): an absolute path always starts with '/' (or a drive letter on
        // Windows), which no sane CLI arg parser will ever mistake for a flag, tesseract included.
        var absoluteImagePath = Path.GetFullPath(imagePath);

        // "stdout" as the output-base tells tesseract to write to stdout instead of a file (never
        // touches the target/sidecar with an output file); "tsv" gives per-word confidence AND text
        // in one invocation, avoiding a second spawn just to get a confidence figure.
        var args = new List<string> { absoluteImagePath, "stdout", "-l", "eng", "--tessdata-dir", tessdata, "tsv" };
        try
        {
            var (exit, stdout, stderr) = await ProcessRunner.RunAsync(
                binary, args, moduleId, "OCR (tesseract)", context.Footprint, ct, timeout: OcrTimeBudget);
            if (exit != 0 && string.IsNullOrWhiteSpace(stdout))
                return new OcrResult(null, null, false, $"tesseract exited {exit}: {Truncate(stderr, 200)}");

            var (text, confidence) = ParseTsv(stdout);
            var (capped, truncated) = ContentExtraction.CapText(text);
            return new OcrResult(capped, confidence, truncated, null);
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: OCR invocation failed for '{imagePath}' — {ex.GetType().Name}: {ex.Message}. Treated as no transcription for this file.");
            return new OcrResult(null, null, false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>Rasterizes an image-only/scanned PDF page-by-page (bounded to
    /// <see cref="MaxOcrPagesPerPdf"/>) into the caller-owned ephemeral scratch dir, then OCRs each
    /// page image — the §6 Q4 image-only-PDF path. Scratch bitmaps are purged by the caller's
    /// try/finally (the same ephemeral-scratch discipline as the browser WAL-copy path); this
    /// method never writes anywhere else. Degrades honestly if the rasterizer binary is absent.</summary>
    public static async Task<OcrResult> RasterizeAndOcrPdfAsync(
        string moduleId, string pdfPath, string scratchDir, int knownPageCount, CollectionContext context, CancellationToken ct)
    {
        var rasterizer = RasterizerBinaryPath(context);
        if (!File.Exists(rasterizer))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: image-only/scanned PDF '{pdfPath}' has no extractable text layer, but " +
                $"the vendored pdfium rasterizer ('{rasterizer}') is not provisioned on the USB sidecar — OCR " +
                "SKIPPED, disclosed honestly (no fabricated transcription). Lab-side provisioning (§17), out " +
                "of this build's scope.");
            return new OcrResult(null, null, false, "pdfium rasterizer not provisioned on sidecar");
        }

        DiscloseBinaryOnce(moduleId, "pdfium rasterizer", rasterizer, context);

        var pagesToRender = Math.Min(knownPageCount <= 0 ? MaxOcrPagesPerPdf : knownPageCount, MaxOcrPagesPerPdf);
        if (knownPageCount > MaxOcrPagesPerPdf)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: '{pdfPath}' has {knownPageCount} pages — OCR bounded to the first " +
                $"{MaxOcrPagesPerPdf} pages (§6 Q8 cap); remaining pages NOT rasterized/OCR'd this run.");

        // Path.GetFullPath() absolute-path guard (see OcrImageAsync) — same "the child's own arg
        // parser might treat a dash-prefixed path as a flag" concern; the rasterizer's exact CLI
        // contract is unverified (no real pdfium_test binary provisioned on this dev host), so this
        // is the cheap, tool-agnostic hardening rather than a "--" marker of unverified support.
        var absolutePdfPath = Path.GetFullPath(pdfPath);
        var pagePrefix = Path.GetFullPath(Path.Combine(scratchDir, "page_" + Guid.NewGuid().ToString("N")));
        var args = new List<string> { "--png", $"--scale=2", $"--last-page={pagesToRender - 1}", absolutePdfPath, pagePrefix };

        try
        {
            var (exit, _, stderr) = await ProcessRunner.RunAsync(
                rasterizer, args, moduleId, "OCR (pdfium rasterize)", context.Footprint, ct, timeout: OcrTimeBudget);

            var pageFiles = Directory.Exists(scratchDir)
                ? Directory.EnumerateFiles(scratchDir, Path.GetFileName(pagePrefix) + "*.png").OrderBy(f => f, StringComparer.Ordinal).ToList()
                : new List<string>();

            if (exit != 0 || pageFiles.Count == 0)
                return new OcrResult(null, null, false, $"rasterization produced no page images (exit {exit}): {Truncate(stderr, 200)}");

            // §6 Q8 "OCR per-file time budget" — AGGREGATE across every page of THIS file, not just
            // OcrTimeBudget per individual tesseract spawn (FIX #4): a 20-page scanned PDF spawning
            // tesseract once per page could otherwise legitimately run ~20x a single page's budget
            // before any timeout ever fired. Once the aggregate deadline passes, stop OCR'ing further
            // pages, keep whatever was already transcribed, and mark the result truncated+disclosed —
            // never silently short the operator on why later pages have no text.
            var deadline = DateTime.UtcNow + AggregateOcrDeadlinePerFile;
            var sb = new StringBuilder();
            var confidences = new List<double>();
            var truncated = false;
            var pagesSkippedByDeadline = 0;
            foreach (var pageFile in pageFiles)
            {
                if (DateTime.UtcNow >= deadline)
                {
                    pagesSkippedByDeadline++;
                    ContentExtraction.TryDelete(pageFile);
                    continue;
                }
                var pageResult = await OcrImageAsync(moduleId, pageFile, context, ct);
                if (pageResult.Text is { Length: > 0 })
                    sb.Append(pageResult.Text).Append('\n');
                if (pageResult.Confidence is { } c)
                    confidences.Add(c);
                if (pageResult.Truncated)
                    truncated = true;
                ContentExtraction.TryDelete(pageFile); // purge each rendered bitmap as soon as OCR'd — never left in scratch longer than needed
            }
            if (pagesSkippedByDeadline > 0)
            {
                truncated = true;
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: '{pdfPath}' hit the {AggregateOcrDeadlinePerFile.TotalSeconds:0}s aggregate " +
                    $"per-file OCR time budget (§6 Q8) — {pagesSkippedByDeadline} remaining page(s) NOT OCR'd this run.");
            }

            var (capped, capTruncated) = ContentExtraction.CapText(sb.ToString());
            return new OcrResult(capped, confidences.Count > 0 ? confidences.Average() : null, truncated || capTruncated, null);
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: PDF rasterization failed for '{pdfPath}' — {ex.GetType().Name}: {ex.Message}.");
            return new OcrResult(null, null, false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    // Gateway #7 M1 discipline folded in: hash + footprint-log a sidecar binary's identity BEFORE
    // it is ever exec'd — once per binary per RUN (a scan may OCR hundreds of images; not
    // re-hashing an identical, unchanged-on-disk binary within the SAME run is a cheap saving).
    // FIX (code-review #1): the dedup set lives on CollectionContext — i.e. PER SCAN — not a
    // process-static field. A GUI/test harness that runs multiple scans in one process must still
    // disclose the binary hash on every scan; a process-lifetime dedup would silently omit it
    // after the first scan.
    private static void DiscloseBinaryOnce(string moduleId, string label, string path, CollectionContext context)
    {
        if (!context.DisclosedSidecarBinaries.TryAdd(path, true))
            return;
        string hash;
        try
        {
            using var stream = File.OpenRead(path);
            hash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            hash = $"(unreadable: {ex.GetType().Name})";
        }
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Content Extraction: sidecar {label} binary '{path}' sha256={hash} — hashed and logged before exec (Gateway #7 M1 discipline).");
    }

    // tesseract's "tsv" config emits one row per detected element: level, page_num, block_num,
    // par_num, line_num, word_num, left, top, width, height, conf, text (tab-separated). Word rows
    // (level 5) carry real text + a 0-100 confidence; non-word rows use conf==-1 and empty text.
    private static (string Text, double? Confidence) ParseTsv(string tsv)
    {
        var sb = new StringBuilder();
        var confidences = new List<double>();
        var lastLineKey = "";
        foreach (var rawLine in tsv.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (line.Length == 0)
                continue;
            var cols = line.Split('\t');
            if (cols.Length < 12 || !int.TryParse(cols[0], out var level) || level != 5)
                continue; // header row or non-word (page/block/par/line) row

            var lineKey = string.Join('.', cols, 1, 4); // page.block.par.line
            if (sb.Length > 0)
                sb.Append(lineKey == lastLineKey ? ' ' : '\n');
            lastLineKey = lineKey;
            sb.Append(cols[11]);

            if (double.TryParse(cols[10], System.Globalization.CultureInfo.InvariantCulture, out var conf) && conf >= 0)
                confidences.Add(conf);
        }
        return (sb.ToString(), confidences.Count > 0 ? confidences.Average() : null);
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
