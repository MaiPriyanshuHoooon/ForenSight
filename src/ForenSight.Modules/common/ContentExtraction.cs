using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Tier-1 managed document/text extractors (docs/decisions/doc-ocr-content-extraction.md §6 LOCKED
/// Q1/Q7/Q10) — bytes-to-text ONLY, no scoring (the collector/analyzer split, §0.1). Every parser
/// here is pure managed .NET, no native binaries (the one native tier, OCR, lives in
/// <see cref="OcrSidecarRunner"/> and is reached only for image files or a PDF whose managed text
/// extraction comes back empty). Every entry point is exception-contained (a hostile/corrupt
/// document degrades to an honest <c>extraction_error</c> fact, never aborts the caller's walk).
///
/// ponytail: known residual risk (security audit HIGH-1, disclosed not hidden) — this class has NO
/// internal wall-clock protection against a hostile OLE2/CFB input (a crafted directory cycle can
/// spin OpenMcdf 2.3.0 forever: GHSA-5qwm-7pvp-w988 / GHSA-jxpf-xq2m-q525, unfixed short of a 3.x
/// bump that would break MsgReader 5.5.0's .msg support). The mitigation lives ONE LAYER UP, in
/// <c>ContentExtractionModule.CollectAsync</c>'s per-file wall-clock deadline — it keeps the SCAN
/// moving, but cannot kill the underlying synchronous loop, so a worker thread can leak until
/// process exit on a truly hostile file. Upgrade path: align MsgReader/OpenMcdf on a mutually
/// compatible version once one exists.
/// </summary>
internal static class ContentExtraction
{
    // ---- Q8 hostile-input caps, every hit footprint-disclosed ---------------------------------

    /// <summary>Input-size cap BEFORE a file is opened — above <see cref="BoundedFileReader"/>'s
    /// 64MB (that cap targets small profile metadata; Lab-Mode document/scan evidence legitimately
    /// runs larger). A file over this is simply not content-extracted — disclosed, never a crash.</summary>
    public const long MaxInputBytes = 200L * 1024 * 1024;

    /// <summary>Extracted-text OUTPUT cap per file/attachment — the actual decompression-bomb
    /// defense (a tiny ZIP part can inflate to gigabytes of XML; this bounds what we ever keep,
    /// not just what we accept in). ~20KB is far more than any bounded report snippet ever needs,
    /// while staying nowhere near "the whole document" (§6 Q7/Q9 — full text is never rendered).</summary>
    public const int MaxExtractedTextChars = 20_000;

    /// <summary>Max PDF pages whose text is read (born-digital tier). Bounds worst-case wall-clock
    /// on a huge legitimate PDF; pages beyond this are disclosed as not-read, never silently skipped.</summary>
    public const int MaxPdfPages = 200;

    /// <summary>EML/MSG attachment (and nested-container) recursion depth — Q10 LOCKED default,
    /// the Nuix "bottomless pit" + zip-bomb lesson. depth=0 is the top-level file itself.</summary>
    public const int MaxRecursionDepth = 2;

    /// <summary>ponytail: a flat per-container cap, not a size-ranked selection — a legitimate email
    /// rarely carries more than a handful of attachments; an attachment BOMB (thousands of tiny
    /// parts) is bounded here rather than by a smarter but unbuilt prioritization scheme.</summary>
    public const int MaxAttachmentsPerContainer = 50;

    /// <summary>MEDIUM-2 hardening (security audit): OLE2/NPOI whole-file loads (OpenMcdf's
    /// <c>CFStream.GetData()</c>, NPOI's <c>HSSFWorkbook(stream)</c> constructor) buffer the
    /// ENTIRE file into managed memory at once — unlike the streaming-ish PdfPig/OOXML paths.
    /// Letting every candidate of these formats run all the way up to the general 200MB
    /// <see cref="MaxInputBytes"/> cap, at <c>Environment.ProcessorCount</c>-wide parallelism
    /// (<c>ContentExtractionModule</c>'s <c>Parallel.ForEachAsync</c>), could OOM a modest host.
    /// Legacy Office/email files are legitimately small in the overwhelming majority of real
    /// casework, so a materially lower, disclosed cap for JUST these formats is the lazy, effective
    /// mitigation — picked over reducing <c>MaxDegreeOfParallelism</c> globally, which would slow
    /// the common (safe) case for every format just to protect against these four.</summary>
    public const long MaxWholeFileLoadBytes = 50L * 1024 * 1024;

    /// <summary>MEDIUM-1 hardening (security audit): aggregate OCR wall-clock budget shared across
    /// ONE top-level file's ENTIRE extraction, including every attachment in its recursion tree —
    /// a crafted mail with many image attachments must not be able to run unbounded OCR just
    /// because each individual image's OCR call is "only" bounded per-invocation
    /// (<c>OcrSidecarRunner</c>'s 60s). Mirrors (but is distinct from) <c>OcrSidecarRunner</c>'s own
    /// <c>AggregateOcrDeadlinePerFile</c> (180s), which is narrower-scoped — it only bounds one
    /// PDF's own rasterized-page loop. This one wraps that AND every standalone-image OCR call
    /// anywhere in the same top-level file's attachment tree; the two nest, they don't duplicate.</summary>
    /// <summary>Per-scan tally of what --no-ocr skipped, keyed off the context like OcrSidecarRunner's stats.</summary>
    internal sealed class OcrOffTally { public long Images, ScannedPdfs; }
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<CollectionContext, OcrOffTally> OcrOffByScan = new();
    internal static OcrOffTally OcrOffFor(CollectionContext context) => OcrOffByScan.GetValue(context, _ => new OcrOffTally());

    internal const string OcrTurnedOffError = "no text layer (scanned/image-only PDF) and OCR turned off by the operator (--no-ocr) — page images not read";

    public static readonly TimeSpan AggregateOcrBudgetPerTopLevelFile = TimeSpan.FromSeconds(180);

    /// <summary>Threaded through one top-level file's whole (possibly recursive) extraction to
    /// enforce <see cref="AggregateOcrBudgetPerTopLevelFile"/>. Created fresh by <see cref="ExtractAsync"/>
    /// when called at depth 0 (the top of a file); every deeper/recursive call reuses the SAME
    /// instance so the clock keeps running across the whole tree, not per-attachment.</summary>
    internal sealed class OcrBudget
    {
        private readonly System.Diagnostics.Stopwatch _sw = System.Diagnostics.Stopwatch.StartNew();
        private readonly TimeSpan _limit;
        public OcrBudget(TimeSpan limit) => _limit = limit;
        public bool Exhausted => _sw.Elapsed >= _limit;
    }

    private static readonly Dictionary<string, string> FormatByExtension = new(StringComparer.OrdinalIgnoreCase)
    {
        [".pdf"] = "pdf",
        [".docx"] = "docx", [".dotx"] = "docx", [".docm"] = "docx",
        [".xlsx"] = "xlsx", [".xlsm"] = "xlsx", [".xltx"] = "xlsx",
        [".pptx"] = "pptx", [".pptm"] = "pptx",
        [".doc"] = "doc", [".dot"] = "doc",
        [".xls"] = "xls", [".xlt"] = "xls",
        [".ppt"] = "ppt", [".pps"] = "ppt",
        [".rtf"] = "rtf",
        [".txt"] = "text", [".csv"] = "text", [".log"] = "text", [".ini"] = "text",
        [".cfg"] = "text", [".conf"] = "text", [".json"] = "text", [".xml"] = "text", [".md"] = "text",
        [".eml"] = "eml",
        [".msg"] = "msg",
        [".png"] = "image", [".jpg"] = "image", [".jpeg"] = "image",
        [".tif"] = "image", [".tiff"] = "image", [".bmp"] = "image",
        // WebP is the format WhatsApp/modern browsers save to, so it is common in real phone and
        // messaging evidence (a real macOS corpus checked while fixing this held 17 of them).
        // leptonica reads it via libwebp, which the sidecar bundle already ships.
        // NOT added: .heic/.heif. iPhone's default, but leptonica has no decoder for it, so listing
        // it would produce a failed-extraction fact for every photo rather than useful text. It
        // needs a decode step this module does not have — tracked, not silently pretended.
        [".webp"] = "image",
    };

    /// <summary>True when <see cref="ExtractAsync"/> would open this file's body (the size caps, --no-ocr and a cloud-only file decide it), so only such files are worth hashing.</summary>
    public static bool WillBeOpened(string path, long size, bool ocrEnabled) =>
        FormatFor(path) is { } f && size > 0 && size <= MaxInputBytes
        && !(f == "image" && !ocrEnabled)
        && !(f is "doc" or "xls" or "ppt" or "msg" && size > MaxWholeFileLoadBytes)
        && !HostFileStat.IsDataless(path);   // a cloud-only file is never read: reading it downloads it

    public static string? FormatFor(string path) => FormatByExtension.GetValueOrDefault(Path.GetExtension(path)) ?? (IsSecretFile(path) ? "text" : null);

    private static readonly HashSet<string> SecretNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".env", ".npmrc", ".netrc", "_netrc", ".pgpass", ".pypirc", ".s3cfg", ".git-credentials", "credentials",
        "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    };
    private static readonly HashSet<string> SecretExtensions = new(StringComparer.OrdinalIgnoreCase) 
    {
        ".pem", ".key", ".ppk", ".p8", ".asc", ".ovpn", ".yml", ".yaml", ".properties", ".toml", ".tfvars", ".tfstate",
    };

    /// <summary>Plain-text files that hold keys and passwords by convention: .env and settings files, PEM keys, cloud, VPN and package logins, and any private key in a .ssh folder.</summary>
    internal static bool IsSecretFile(string path)
    {
        var slash = path.LastIndexOfAny(new[] { '/', '\\' });   // the path can come from another OS (a phone or a mounted volume)
        var name = path[(slash + 1)..];
        if (SecretNames.Contains(name) || SecretExtensions.Contains(Path.GetExtension(name))) return true;
        if (name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase)) return true;
        if (name == "config" && slash > 0 && path[..slash].EndsWith(".kube", StringComparison.Ordinal)) return true;
        return slash > 0 && !name.Contains('.') && path[..slash].EndsWith(".ssh", StringComparison.Ordinal)
            && name is not ("known_hosts" or "config" or "authorized_keys" or "agent");
    }

    public static bool IsSupported(string? fileName) => !string.IsNullOrEmpty(fileName) && FormatFor(fileName) is not null;

    /// <summary>Caps a text blob to <see cref="MaxExtractedTextChars"/>. Shared by every extractor
    /// (including <see cref="OcrSidecarRunner"/>) so there is exactly one place the output-size
    /// decompression-bomb defense lives.</summary>
    public static (string Text, bool Truncated) CapText(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return ("", false);
        return text.Length <= MaxExtractedTextChars ? (text, false) : (text[..MaxExtractedTextChars], true);
    }

    /// <summary>
    /// Extracts text from one file, dispatching by format. Returns 0..N facts — 1 for most
    /// formats, N for a container (EML/MSG) whose supported attachments recurse through this same
    /// method at <paramref name="depth"/> + 1 (bounded by <see cref="MaxRecursionDepth"/>).
    /// <paramref name="scratchDir"/> is the caller-owned ephemeral scratch dir (never the target)
    /// for attachment materialization + PDF-rasterization spill. Never throws for a hostile/corrupt
    /// input — degrades to an <c>extraction_error</c>-bearing fact instead (§0.2/§4).
    ///
    /// <paramref name="ocrBudget"/> null means "this IS the top-level file" (depth 0 by
    /// construction from <c>ContentExtractionModule</c>) — a fresh <see cref="OcrBudget"/> is
    /// created and threaded down through every recursive/attachment call so the WHOLE tree shares
    /// one <see cref="AggregateOcrBudgetPerTopLevelFile"/> clock (MEDIUM-1 hardening).
    ///
    /// ponytail / HIGH-1 residual risk (documented, not silently accepted): this method itself has
    /// NO wall-clock protection — <paramref name="ct"/> is only ever checked at a few explicit
    /// <c>ThrowIfCancellationRequested()</c> points (PDF page loop) because the OLE2/NPOI/PdfPig
    /// calls underneath are synchronous, CPU-bound, and DO NOT observe cancellation at all. A
    /// crafted OLE2/CFB directory cycle (OpenMcdf 2.3.0's known DoS shape, GHSA-5qwm-7pvp-w988 /
    /// GHSA-jxpf-xq2m-q525 — NOT upgradeable to 3.x here without breaking MsgReader 5.5.0's .msg
    /// path, which is built against OpenMcdf's 2.x API; a MsgReader 6.x + OpenMcdf 3.x combo would
    /// reintroduce the .NET 10 preview dependency cascade this build deliberately rejected) can
    /// therefore hang THIS call forever. The actual mitigation is one layer up, in
    /// <c>ContentExtractionModule.CollectAsync</c>'s per-file wall-clock deadline: it races this
    /// Task against a timeout and moves the SCAN on regardless, but it cannot forcibly kill a
    /// running synchronous loop — an abandoned call can leak one worker thread/core until process
    /// exit. Full removal of that residual is blocked on the MsgReader/OpenMcdf version coupling;
    /// tracked as a revisit (align them once a clean combo exists).
    /// </summary>
    public static async Task<IReadOnlyList<Fact>> ExtractAsync(
        string moduleId, string path, CollectionContext context, string scratchDir,
        int depth, string? containerPath, CancellationToken ct, OcrBudget? ocrBudget = null)
    {
        var format = FormatFor(path);
        if (format is null)
            return Array.Empty<Fact>();

        long size;
        try { size = new FileInfo(path).Length; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Array.Empty<Fact>(); }

        if (size == 0)
            return Array.Empty<Fact>();

        if (size > MaxInputBytes)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: {Path.GetFileName(path)} is too large and was not opened. '{path}' ({size:N0} bytes) exceeds the {MaxInputBytes / (1024 * 1024)}MB " +
                "input-size cap, which protects against hostile files.");
            return Single(Degraded(moduleId, path, format, containerPath, depth,
                $"input exceeds {MaxInputBytes / (1024 * 1024)}MB cap — not read"));
        }

        // MEDIUM-2 hardening: a lower, format-specific cap for the whole-file-buffering OLE2/NPOI
        // parsers (see MaxWholeFileLoadBytes doc). Checked separately from the general cap above so
        // the disclosure names the ACTUAL reason (memory amplification, not just "big file").
        if (format is "doc" or "xls" or "ppt" or "msg" && size > MaxWholeFileLoadBytes)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: {Path.GetFileName(path)} is too large to open and was not read. '{path}' ({size:N0} bytes) exceeds the {MaxWholeFileLoadBytes / (1024 * 1024)}MB " +
                "whole-file-load cap for OLE2/legacy-Office/email formats (a memory limit — " +
                "OpenMcdf/NPOI/MsgReader buffer the entire file in memory at once, unlike the streaming-ish PdfPig/OOXML " +
                "paths) — not opened for extraction.");
            return Single(Degraded(moduleId, path, format, containerPath, depth,
                $"input exceeds the {MaxWholeFileLoadBytes / (1024 * 1024)}MB OLE2/whole-file-load cap — not read"));
        }

        var budget = ocrBudget ?? new OcrBudget(AggregateOcrBudgetPerTopLevelFile);

        // --no-ocr: an image is never opened, only counted for the footprint line.
        if (format == "image" && !context.OcrEnabled)
        {
            Interlocked.Increment(ref OcrOffFor(context).Images);
            return Array.Empty<Fact>();
        }

        IReadOnlyList<Fact> facts;
        try
        {
            facts = format switch
            {
                "pdf" => Single(await ExtractPdfAsync(moduleId, path, context, scratchDir, containerPath, depth, budget, ct)),
                "docx" => Single(ExtractOoxml(moduleId, path, "docx", containerPath, depth)),
                "pptx" => Single(ExtractOoxml(moduleId, path, "pptx", containerPath, depth)),
                "xlsx" => Single(ExtractXlsx(moduleId, path, containerPath, depth)),
                "doc" => Single(ExtractLegacyDoc(moduleId, path, containerPath, depth)),
                "xls" => Single(ExtractLegacyXls(moduleId, path, containerPath, depth)),
                "ppt" => Single(ExtractLegacyPpt(moduleId, path, containerPath, depth)),
                "rtf" => Single(ExtractRtf(moduleId, path, containerPath, depth)),
                "text" => Single(ExtractPlainText(moduleId, path, containerPath, depth)),
                "eml" => await ExtractEmlAsync(moduleId, path, context, scratchDir, containerPath, depth, budget, ct),
                "msg" => await ExtractMsgAsync(moduleId, path, context, scratchDir, containerPath, depth, budget, ct),
                "image" => Single(await ExtractImageAsync(moduleId, path, context, scratchDir, containerPath, depth, budget, ct)),
                _ => Array.Empty<Fact>(),
            };
        }
        // Hostile/corrupt document input is untrusted-by-construction (§0.2) — every parser above
        // can throw in ways specific to its own format (a truncated ZIP, a malformed OLE2 CFB, a
        // PDF with a broken xref). Degrade to one honest fact rather than lose the rest of the
        // walk's completed facts (the MemoryAcquirerRunner "any non-cancellation failure degrades"
        // precedent, applied per-file here instead of per-run).
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // TypeInitializationException.Message never names the real cause (e.g. a static cctor
            // failure) — walk InnerException so the footprint shows what actually broke, not just the wrapper.
            var description = DescribeException(ex);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: {Path.GetFileName(path)} could not be read as {format}. '{path}' failed to parse ({description}). Skipped; other files are unaffected.");
            facts = Single(Degraded(moduleId, path, format, containerPath, depth, description));
        }

        // Gateway #10 staleness ROOT-FIX (docs/decisions/content-search-index.md §6 Q8): stamp the source file's SHA-256 on THIS path's
        // fact(s) as the content-search baseline. The digest comes from the scan-wide ContentIdentity, so a file the pre-pass or OCR
        // already hashed is not read again. Attachment facts carry a different path and are stamped by their own recursive call.
        var sourceDocSha256 = await ContentIdentity.For(context).Sha256Async(path, ct);
        return sourceDocSha256 is null ? facts : StampSourceDocSha256(facts, path, sourceDocSha256);
    }

    /// <summary>The light fact for a byte-identical repeat of <paramref name="leaderPath"/>: where it is and which file carries its text.
    /// The leader's concealment signals (password protection, ciphertext class) are content properties, so the copy carries them too.</summary>
    public static Fact BuildCopyFact(string moduleId, string path, string format, string sha256, string leaderPath, Fact? leaderRow = null)
    {
        var fields = new Dictionary<string, string?>
        {
            ["path"] = path,
            ["directory"] = Path.GetDirectoryName(path),
            ["format"] = format,
            ["source_doc_sha256"] = sha256,
            ["same_content_as"] = leaderPath,
            ["extraction_method"] = CopyExtractionMethod,
            ["sensitive"] = "true",
        };
        foreach (var key in CopiedContentSignals)
            if (leaderRow?.Fields.GetValueOrDefault(key) is { Length: > 0 } v) fields[key] = v;
        return new(moduleId, "Document Content", FactClassification.SystemContextMetric, fields);
    }

    private static readonly string[] CopiedContentSignals = { "extraction_error", "content_class", "content_class_reason" };

    public const string CopyExtractionMethod = "identical to an earlier file, not re-read";

    /// <summary>True for a copy fact built by <see cref="BuildCopyFact"/>.</summary>
    public static bool IsCopyFact(Fact f) => f.Fields.TryGetValue("same_content_as", out var v) && !string.IsNullOrEmpty(v);

    /// <summary>True when an extraction error may clear on a second try (a timeout, an exception, a spent OCR budget), so a copy must not inherit it.</summary>
    public static bool IsTransientError(string? error) =>
        !string.IsNullOrWhiteSpace(error)
        && (error.Contains("deadline", StringComparison.OrdinalIgnoreCase) || error.Contains("budget", StringComparison.OrdinalIgnoreCase)
            || error.Contains("timeout", StringComparison.OrdinalIgnoreCase) || error.Contains("timed out", StringComparison.OrdinalIgnoreCase)
            || error.Contains("Exception", StringComparison.Ordinal) || error.Contains("incompatible", StringComparison.OrdinalIgnoreCase)
            || error.Contains("cancel", StringComparison.OrdinalIgnoreCase));

    /// <summary>Adds <c>source_doc_sha256</c> to every fact whose <c>path</c> equals <paramref name="path"/>
    /// and doesn't already carry one. Rebuilds only the matched facts (records are immutable); returns
    /// the original list untouched when nothing matches.</summary>
    private static IReadOnlyList<Fact> StampSourceDocSha256(IReadOnlyList<Fact> facts, string path, string sha)
    {
        List<Fact>? rebuilt = null;
        for (var i = 0; i < facts.Count; i++)
        {
            var f = facts[i];
            if (f.Fields.TryGetValue("path", out var p) && string.Equals(p, path, StringComparison.Ordinal)
                && !f.Fields.ContainsKey("source_doc_sha256"))
            {
                var fields = new Dictionary<string, string?>(f.Fields) { ["source_doc_sha256"] = sha };
                (rebuilt ??= new List<Fact>(facts))[i] = f with { Fields = fields };
            }
        }
        return rebuilt ?? facts;
    }

    /// <summary>Formats an exception plus its InnerException chain, bounded to 4 levels (hostile-input
    /// safe — a pathological chain can't grow the footprint line unbounded). Every parser above shares
    /// this one catch site, so this fixes diagnosability for all of them at once, not just PDF.</summary>
    private static string DescribeException(Exception ex)
    {
        var parts = new List<string>();
        for (var cur = ex; cur is not null && parts.Count < 4; cur = cur.InnerException)
            parts.Add($"{cur.GetType().Name}: {cur.Message}");
        return string.Join(" <- caused by: ", parts);
    }

    // ---- PDF: PdfPig born-digital text, router into Tier-2 rasterize+OCR when empty -----------

    private static async Task<Fact> ExtractPdfAsync(
        string moduleId, string path, CollectionContext context, string scratchDir, string? containerPath, int depth, OcrBudget ocrBudget, CancellationToken ct)
    {
        int pageCount;
        var sb = new StringBuilder();
        var pageCapHit = false;

        // LOW-2 hardening: an explicit read-only, share-permissive FileStream (matching every other
        // extractor in this file) rather than trusting PdfDocument.Open(string)'s own internal open
        // mode/sharing defaults.
        using var stream = ReadOnlyOpen.Open(path);
        using (var document = UglyToad.PdfPig.PdfDocument.Open(stream))
        {
            pageCount = document.NumberOfPages;
            var pagesToRead = Math.Min(pageCount, MaxPdfPages);
            for (var i = 1; i <= pagesToRead; i++)
            {
                ct.ThrowIfCancellationRequested();
                var page = document.GetPage(i);
                // layout-ordered text keeps the gaps between separate runs (page.Text glued a footer + page number onto the next line's email)
                sb.Append('\f').Append(UglyToad.PdfPig.DocumentLayoutAnalysis.TextExtractor.ContentOrderTextExtractor.GetText(page)).Append('\n');   // form feed opens each page so hits can name their page
                if (sb.Length >= MaxExtractedTextChars)
                {
                    pageCapHit = true;
                    break;
                }
            }
            if (pageCount > MaxPdfPages)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: only the first {MaxPdfPages} pages of {Path.GetFileName(path)} were read for text. '{path}' has {pageCount} pages; extraction is capped.");
                pageCapHit = true;
            }
        }

        var (capped, capTruncated) = CapText(sb.ToString());
        var truncated = pageCapHit || capTruncated;

        // Router (Option C, §4): PdfPig found essentially no text on a PDF that DOES have pages ->
        // image-only/scanned -> Tier 2. Threshold is deliberately tiny (not "zero") — a scanned PDF
        // can carry a stray text-layer artifact (a watermark, a page-number OCR layer some scanners
        // add) without being genuinely text-searchable.
        if (pageCount > 0 && capped.Trim().Length < 20)
        {
            // --no-ocr: kept as a coverage-gap row so the examiner sees which scans were not read.
            if (!context.OcrEnabled)
            {
                Interlocked.Increment(ref OcrOffFor(context).ScannedPdfs);
                return BuildFact(moduleId, path, "pdf", "pdfpig", null, false, pageCount, null, containerPath, depth,
                    OcrTurnedOffError, probabilistic: false);
            }

            // MEDIUM-1 hardening: the aggregate OCR budget for this whole top-level file/attachment
            // tree may already be spent (e.g. earlier sibling attachments burned it) — skip this
            // PDF's rasterize+OCR entirely rather than starting a run doomed to be cut short anyway.
            if (ocrBudget.Exhausted)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: {Path.GetFileName(path)} was not read for text because the time allowed was used up. '{path}' OCR skipped: the {AggregateOcrBudgetPerTopLevelFile.TotalSeconds:0}s " +
                    "aggregate per-top-level-file OCR budget was already exhausted by earlier work in this " +
                    "file's own attachment tree.");
                return BuildFact(moduleId, path, "pdf", "ocr-tesseract+embedded-image", null, false, pageCount, null, containerPath, depth,
                    "aggregate per-file/container OCR time budget exhausted before this PDF could be rasterized", probabilistic: false);
            }

            var ocr = await OcrSidecarRunner.RasterizeAndOcrPdfAsync(moduleId, path, scratchDir, pageCount, context, ct);
            return ocr.Text is { Length: > 0 }
                ? BuildFact(moduleId, path, "pdf", "ocr-tesseract+embedded-image", ocr.Text, ocr.Truncated, pageCount, ocr.Confidence, containerPath, depth, null, probabilistic: true)
                : BuildFact(moduleId, path, "pdf", "ocr-tesseract+embedded-image", null, false, pageCount, null, containerPath, depth, ocr.Error ?? "no text layer and OCR produced nothing", probabilistic: false);
        }

        return BuildFact(moduleId, path, "pdf", "pdfpig", capped, truncated, pageCount, null, containerPath, depth, null, probabilistic: false);
    }

    // ---- OOXML (DOCX/XLSX/PPTX): raw ZIP + System.Xml, zero extra dep, AOT-clean ---------------

    private static Fact ExtractOoxml(string moduleId, string path, string format, string? containerPath, int depth)
    {
        using var stream = ReadOnlyOpen.Open(path);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);

        IEnumerable<ZipArchiveEntry> parts = format switch
        {
            "docx" => archive.Entries.Where(e => string.Equals(e.FullName, "word/document.xml", StringComparison.OrdinalIgnoreCase)),
            "pptx" => archive.Entries.Where(e =>
                e.FullName.StartsWith("ppt/slides/slide", StringComparison.OrdinalIgnoreCase) &&
                e.FullName.EndsWith(".xml", StringComparison.OrdinalIgnoreCase)),
            // ponytail: shared-string table only (covers the vast majority of real xlsx text
            // content) — per-cell inline strings and formula results are NOT walked. Upgrade path:
            // also read xl/worksheets/sheet*.xml inline <is><t> runs if that gap proves real.
            "xlsx" => archive.Entries.Where(e => string.Equals(e.FullName, "xl/sharedStrings.xml", StringComparison.OrdinalIgnoreCase)),
            _ => Enumerable.Empty<ZipArchiveEntry>(),
        };

        var sb = new StringBuilder();
        var truncated = false;
        foreach (var entry in parts.OrderBy(e => e.FullName, StringComparer.Ordinal))
        {
            if (sb.Length >= MaxExtractedTextChars)
            {
                truncated = true;
                break;
            }
            if (AppendTextNodes(entry, sb))
                truncated = true;
        }

        var (capped, capTruncated) = CapText(sb.ToString());
        return BuildFact(moduleId, path, format, "ooxml-zip-xml", capped, truncated || capTruncated, null, null, containerPath, depth, null, probabilistic: false);
    }

    // Decompression-bomb defense: bound the bytes actually READ from the (attacker-declared,
    // untrusted) zip entry, never trust ZipArchiveEntry.Length. Generous headroom over the text
    // cap for XML markup overhead around each <t> run. Returns whether this entry's text is
    // KNOWN-INCOMPLETE (FIX #3, code review): the byte-cap read itself stopped short of the
    // entry's real end, or a malformed/truncated-mid-element XmlException fired — either way the
    // caller must not claim this part was read in full.
    private static bool AppendTextNodes(ZipArchiveEntry entry, StringBuilder sb)
    {
        var (xml, byteCapped) = ReadEntryCappedText(entry, MaxExtractedTextChars * 8);
        try
        {
            using var reader = System.Xml.XmlReader.Create(new StringReader(xml),
                new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null });
            while (reader.Read())
            {
                if (sb.Length >= MaxExtractedTextChars)
                    return true; // char-cap hit mid-part — this part's remaining <t> runs were never read
                // Local-name match only: docx uses w:t, pptx uses a:t, xlsx sharedStrings uses
                // (bare) t — all resolve to local name "t", one code path covers all three.
                //
                // Reads the element's text incrementally (not via ReadElementContentAsString())
                // deliberately: a decompression-bomb-shaped file whose ENTIRE payload is one
                // oversized <t> run gets its raw XML cut off mid-text by ReadEntryCappedText's
                // byte cap above, with no closing tag ever following. ReadElementContentAsString()
                // buffers the whole element before returning, so on that truncated tail it throws
                // BEFORE yielding anything — the catch below then discards a fully-populated
                // Text node's already-parsed content along with it, leaving sb empty and
                // "truncated" never set despite the cap having very much been hit (the bug this
                // comment used to describe as handled). Appending each Text/CDATA node's value as
                // it is read means the large legitimate prefix survives even when the loop's next
                // Read() call hits the same truncation and throws.
                // A paragraph, table row, line break or slide boundary becomes a real newline.
                // Without this every run in the document concatenated into one wall of text: a docx
                // heading ran straight into the sentence under it, and a table's cells into each
                // other. These are the OOXML block elements across all three formats — w:p and w:tr
                // in Word, a:p in PowerPoint, w:br/a:br for explicit breaks.
                if (reader.NodeType == System.Xml.XmlNodeType.EndElement
                    && reader.LocalName is "p" or "tr" or "br"
                    && sb.Length > 0 && sb[^1] != '\n')
                {
                    sb.Append('\n');
                }

                if (reader.NodeType == System.Xml.XmlNodeType.Element && reader.LocalName == "t" && !reader.IsEmptyElement)
                {
                    // Runs are separate <t> elements even mid-sentence, and appending them with no
                    // separator glued adjacent values together -- in an xlsx string pool it produced
                    // one unbroken run of every header followed by every value. A space between runs
                    // is the minimum that keeps words and values distinct.
                    if (sb.Length > 0 && sb[^1] is not (' ' or '\n'))
                        sb.Append(' ');

                    var elementDepth = reader.Depth;
                    while (reader.Read() && !(reader.NodeType == System.Xml.XmlNodeType.EndElement && reader.Depth == elementDepth))
                    {
                        if (reader.NodeType is System.Xml.XmlNodeType.Text or System.Xml.XmlNodeType.SignificantWhitespace or System.Xml.XmlNodeType.CDATA)
                            sb.Append(reader.Value);
                        if (sb.Length >= MaxExtractedTextChars)
                            return true;
                    }
                    sb.Append(' ');
                }
            }
        }
        catch (System.Xml.XmlException)
        {
            // Truncated mid-element by the byte cap, or genuinely malformed XML — keep whatever
            // was already gathered rather than losing the whole part, but this part is definitely
            // NOT known-complete either way.
            return true;
        }
        return byteCapped;
    }

    private static (string Text, bool Truncated) ReadEntryCappedText(ZipArchiveEntry entry, int maxBytes)
    {
        using var entryStream = entry.Open();
        using var mem = new MemoryStream();
        var buffer = new byte[81920];
        long total = 0;
        int n;
        while (total < maxBytes && (n = entryStream.Read(buffer, 0, (int)Math.Min(buffer.Length, maxBytes - total))) > 0)
        {
            mem.Write(buffer, 0, n);
            total += n;
        }
        // Truncated iff the loop stopped because the byte cap was hit, not because the entry
        // ended — confirmed by checking whether at least one more byte was still available,
        // rather than assuming total==maxBytes always means "there was more" (the entry could
        // have ended exactly at the cap).
        var truncated = total >= maxBytes && entryStream.ReadByte() != -1;
        mem.Position = 0;
        using var sr = new StreamReader(mem, Encoding.UTF8);
        return (sr.ReadToEnd(), truncated);
    }

    // ---- Legacy OLE2 Office DOC/PPT (Q1 LOCKED "build it, don't silently drop") ------------------
    // NPOI's modern NuGet package ships NO HWPF/HSLF (Scratchpad) assembly — verified against both
    // 2.7.1 and 2.8.0, neither exposes NPOI.HWPF/NPOI.HSLF at all, so a structured-fidelity parse
    // via NPOI is simply not available from this dependency. OpenMcdf (already resolved
    // transitively, MPL-2.0, §17 license-checked) opens the raw OLE2/CFB container read-only and we
    // pull the document's words via a BOUNDED printable-character-run heuristic over the
    // WordDocument/PowerPoint Document stream bytes — content for the keyword/PII analyzers, not
    // perfect fidelity. Every such fact is marked "heuristic_extraction" (the doc/ppt sibling of
    // OCR's "probabilistic_transcription" caveat, §6 Q9 honesty posture) — never presented as a
    // structured parse.

    private static Fact ExtractLegacyDoc(string moduleId, string path, string? containerPath, int depth)
    {
        using var stream = ReadOnlyOpen.Open(path);
        using var cf = new OpenMcdf.CompoundFile(stream, OpenMcdf.CFSUpdateMode.ReadOnly, OpenMcdf.CFSConfiguration.Default);
        if (!cf.RootStorage.TryGetStream("WordDocument", out var wordStream))
            throw new InvalidDataException("'WordDocument' stream not found in OLE2 container — not a valid .doc");
        var text = ExtractPrintableTextRuns(wordStream.GetData());
        var (capped, truncated) = CapText(text);
        return BuildFact(moduleId, path, "doc", "ole2-heuristic", capped, truncated, null, null, containerPath, depth, null, probabilistic: false, heuristic: true);
    }

    private static Fact ExtractLegacyXls(string moduleId, string path, string? containerPath, int depth)
    {
        using var stream = ReadOnlyOpen.Open(path);
        var (capped, truncated) = CapText(WorkbookToText(new NPOI.HSSF.UserModel.HSSFWorkbook(stream)));
        return BuildFact(moduleId, path, "xls", "npoi-legacy-xls", capped, truncated, null, null, containerPath, depth, null, probabilistic: false);
    }

    /// <summary>
    /// A modern spreadsheet, read through the SAME row-and-cell walk the legacy .xls path uses.
    ///
    /// It previously went through the generic OOXML text walk, which for xlsx reads ONLY
    /// `xl/sharedStrings.xml` — the workbook's deduplicated string POOL. That file has no rows, no
    /// columns and no order beyond interning order, so a KYC ledger came out as
    /// "name email phone aadhaar pan card upi wallet Raj Kapoor raj.kapoor@example.com …": every
    /// header first, then every value, with nothing tying a value to its column. Unreadable, and
    /// worse, a PII hit landed with no way to tell WHICH field it came from.
    /// </summary>
    /// <summary>Uncompressed bytes a workbook may hold before it is read by the STREAMING walk
    /// instead. NPOI materialises the whole workbook, so a decompression-bomb-shaped file must never
    /// reach it — §0.2, document input is untrusted by construction.</summary>
    private const long MaxWorkbookUncompressedBytes = 48L * 1024 * 1024;

    private static Fact ExtractXlsx(string moduleId, string path, string? containerPath, int depth)
    {
        // Two paths on purpose. The row walk gives a readable, column-labelled rendering and is what
        // an ordinary spreadsheet gets. Anything oversized or malformed falls back to the capped
        // streaming reader, which is bounded by construction: on that path the output is the flat
        // string pool again, but boundedness is the only property that matters for hostile input.
        try
        {
            if (UncompressedSize(path) <= MaxWorkbookUncompressedBytes)
            {
                using var stream = ReadOnlyOpen.Open(path);
                var (capped, truncated) = CapText(WorkbookToText(new NPOI.XSSF.UserModel.XSSFWorkbook(stream)));
                return BuildFact(moduleId, path, "xlsx", "npoi-xlsx", capped, truncated, null, null, containerPath, depth, null, probabilistic: false);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            // Not a well-formed workbook — a renamed file, a truncated archive, or a part NPOI
            // rejects. The streaming walk still recovers whatever text is in there.
        }

        return ExtractOoxml(moduleId, path, "xlsx", containerPath, depth);
    }

    /// <summary>Total uncompressed size an archive declares, read from the central directory without
    /// decompressing anything.</summary>
    private static long UncompressedSize(string path)
    {
        using var stream = ReadOnlyOpen.Open(path);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        long total = 0;
        foreach (var entry in archive.Entries)
        {
            total += entry.Length;
            if (total > MaxWorkbookUncompressedBytes)
                return total; // no need to keep counting past the bound
        }
        return total;
    }

    /// <summary>
    /// Renders a workbook as text a person can read (CLAUDE.md §4A). Where the first row is a header
    /// — every cell non-empty and none of them numeric, which is what a header row looks like — each
    /// data row is written as one `column: value` per LINE, so a name, an email and a card number
    /// are three labelled lines rather than one run-on string. Sheets without a header row fall back
    /// to pipe-separated cells, which still preserves the row and column boundaries the old flat
    /// extraction destroyed.
    /// </summary>
    private static string WorkbookToText(NPOI.SS.UserModel.IWorkbook wb)
    {
        var sb = new StringBuilder();
        for (var s = 0; s < wb.NumberOfSheets && sb.Length < MaxExtractedTextChars; s++)
        {
            var sheet = wb.GetSheetAt(s);
            if (sb.Length > 0) sb.Append('\n');
            sb.Append("[Sheet: ").Append(sheet.SheetName).Append("]\n");

            var header = HeaderRowOf(sheet);
            var headers = header is null ? null : new { header.Value.RowNum, header.Value.Labels };
            foreach (NPOI.SS.UserModel.IRow row in sheet)
            {
                if (sb.Length >= MaxExtractedTextChars)
                    break;
                // The header row itself is printed once as a plain line; its labels then prefix
                // every data row below, so it is never repeated as a row of values.
                if (headers is not null && row.RowNum == headers.RowNum)
                {
                    sb.Append(string.Join(" | ", headers.Labels)).Append('\n');
                    continue;
                }

                var cells = new List<(int Column, string Value)>();
                foreach (NPOI.SS.UserModel.ICell cell in row)
                {
                    var v = CellText(cell).Trim();
                    if (!string.IsNullOrEmpty(v))
                        cells.Add((cell.ColumnIndex, v));
                }
                if (cells.Count == 0)
                    continue;

                if (headers is null)
                {
                    sb.Append(string.Join(" | ", cells.Select(c => c.Value))).Append('\n');
                    continue;
                }

                sb.Append("Row ").Append(row.RowNum + 1).Append(":\n");
                foreach (var (column, value) in cells)
                {
                    var label = column < headers.Labels.Count && headers.Labels[column].Length > 0
                        ? headers.Labels[column]
                        : $"Column {column + 1}";
                    sb.Append("  ").Append(label).Append(": ").Append(value).Append('\n');
                }
            }
        }
        return sb.ToString();
    }

    /// <summary>The sheet's header row, when it has one: the first non-empty row, every cell filled
    /// and every cell textual. A numeric first row is data, not labels.</summary>
    private static (int RowNum, List<string> Labels)? HeaderRowOf(NPOI.SS.UserModel.ISheet sheet)
    {
        const int MaxHeaderColumns = 64; // beyond this the labelled form costs more than it explains
        foreach (NPOI.SS.UserModel.IRow row in sheet)
        {
            var labels = new List<string>();
            var complete = true;
            for (var c = 0; c < row.LastCellNum && c < MaxHeaderColumns; c++)
            {
                var cell = row.GetCell(c);
                var text = cell is null ? "" : CellText(cell).Trim();
                if (text.Length == 0 || cell?.CellType == NPOI.SS.UserModel.CellType.Numeric)
                {
                    complete = false;
                    break;
                }
                labels.Add(text);
            }
            // Only the FIRST non-empty row is considered — a header cannot be halfway down a sheet.
            return complete && labels.Count > 1 ? (row.RowNum, labels) : null;
        }
        return null;
    }

    private static string CellText(NPOI.SS.UserModel.ICell cell)
    {
        try
        {
            return cell.CellType switch
            {
                NPOI.SS.UserModel.CellType.String => cell.StringCellValue ?? "",
                NPOI.SS.UserModel.CellType.Boolean => cell.BooleanCellValue.ToString(),
                NPOI.SS.UserModel.CellType.Numeric or NPOI.SS.UserModel.CellType.Formula => cell.ToString() ?? "",
                _ => "",
            };
        }
        catch (Exception) // a formula cell with no cached value, or a locale-dependent format NPOI can't stringify
        {
            return "";
        }
    }

    private static Fact ExtractLegacyPpt(string moduleId, string path, string? containerPath, int depth)
    {
        using var stream = ReadOnlyOpen.Open(path);
        using var cf = new OpenMcdf.CompoundFile(stream, OpenMcdf.CFSUpdateMode.ReadOnly, OpenMcdf.CFSConfiguration.Default);
        if (!cf.RootStorage.TryGetStream("PowerPoint Document", out var pptStream))
            throw new InvalidDataException("'PowerPoint Document' stream not found in OLE2 container — not a valid .ppt");
        var text = ExtractPrintableTextRuns(pptStream.GetData());
        var (capped, truncated) = CapText(text);
        return BuildFact(moduleId, path, "ppt", "ole2-heuristic", capped, truncated, null, null, containerPath, depth, null, probabilistic: false, heuristic: true);
    }

    /// <summary>
    /// ponytail: a bounded "strings"-class heuristic (the same family as Eric Zimmerman's
    /// <c>bstrings</c>, cited as exactly this kind of last-ditch fallback in the gateway's baseline
    /// survey), NOT a structured binary-format parse — Word/PowerPoint's legacy OLE2 streams
    /// interleave the actual paragraph/run text (predominantly UTF-16LE) with FIB/record framing
    /// this does not decode. Tries UTF-16LE runs first (the common case for Word 97+-saved
    /// documents); if that yields little, ALSO tries 8-bit printable-ASCII runs (older/"fast-saved"
    /// 8-bit text) and keeps whichever is longer. Bounded by <see cref="MaxExtractedTextChars"/> so
    /// a huge stream never costs more scan time than the cap already allows elsewhere. Marked
    /// <c>heuristic_extraction=true</c> on the emitted fact — never presented as a structured parse.
    /// Upgrade path: NPOI's separate (unpublished-to-NuGet) Scratchpad source, or a vetted 3rd-party
    /// HWPF/HSLF-class parser, if real casework shows this heuristic missing too much text.
    /// </summary>
    private static string ExtractPrintableTextRuns(byte[] data)
    {
        var utf16 = ExtractRuns(data, wide: true);
        if (utf16.Trim().Length >= 50)
            return utf16;
        var ascii = ExtractRuns(data, wide: false);
        return ascii.Length > utf16.Length ? ascii : utf16;

        static string ExtractRuns(byte[] bytes, bool wide)
        {
            const int minRunChars = 4;
            var sb = new StringBuilder();
            var run = new StringBuilder();
            var step = wide ? 2 : 1;
            for (var i = 0; i + step <= bytes.Length && sb.Length < MaxExtractedTextChars; i += step)
            {
                var c = wide ? (char)(bytes[i] | (bytes[i + 1] << 8)) : (char)bytes[i];
                if (c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c < 0x7F))
                {
                    run.Append(c == '\r' ? '\n' : c);
                }
                else
                {
                    if (run.Length >= minRunChars)
                        sb.Append(run).Append(' ');
                    run.Clear();
                }
            }
            if (run.Length >= minRunChars)
                sb.Append(run);
            return sb.ToString();
        }
    }

    // ---- RTF: a small bounded control-word stripper (curated common case, not the full spec) ---

    private static Fact ExtractRtf(string moduleId, string path, string? containerPath, int depth)
    {
        var raw = ReadFileCappedChars(path, MaxExtractedTextChars * 6);
        var text = StripRtf(raw);
        var (capped, truncated) = CapText(text);
        return BuildFact(moduleId, path, "rtf", "rtf-stripper", capped, truncated, null, null, containerPath, depth, null, probabilistic: false);
    }

    /// <summary>
    /// ponytail: a curated stripper for the common case (skips non-text destination groups —
    /// fonttbl/colortbl/stylesheet/info/pict/object — handles \par/\line/\tab and \'hh hex-escaped
    /// bytes) rather than a full RTF-spec parser. Does NOT resolve \uNNNN Unicode escapes (their
    /// mandatory ANSI fallback character is emitted as-is instead) — real-world non-ASCII RTF text
    /// may render approximately. Upgrade path: a vetted RtfPipe-class library if that gap proves
    /// real on actual case RTF.
    /// </summary>
    private static string StripRtf(string rtf)
    {
        var sb = new StringBuilder();
        var groupSkip = new Stack<bool>();
        var skipping = false;
        var i = 0;
        while (i < rtf.Length)
        {
            var c = rtf[i];
            if (c == '\\' && i + 1 < rtf.Length)
            {
                i++;
                var ctrl = rtf[i];
                if (ctrl == '\'') // \'hh — one hex-escaped byte
                {
                    if (i + 2 < rtf.Length && byte.TryParse(rtf.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b))
                    {
                        if (!skipping)
                            sb.Append((char)b);
                        i += 3;
                    }
                    else i++;
                    continue;
                }
                if (ctrl is '\\' or '{' or '}')
                {
                    if (!skipping)
                        sb.Append(ctrl);
                    i++;
                    continue;
                }
                if (!char.IsLetter(ctrl))
                {
                    i++; // a control symbol we don't special-case (e.g. \~, \_, \-) — skip it
                    continue;
                }
                var start = i;
                while (i < rtf.Length && char.IsLetter(rtf[i]))
                    i++;
                var word = rtf[start..i];
                while (i < rtf.Length && (char.IsDigit(rtf[i]) || rtf[i] == '-'))
                    i++;
                if (i < rtf.Length && rtf[i] == ' ')
                    i++;

                if (word is "par" or "line")
                {
                    if (!skipping) sb.Append('\n');
                }
                else if (word == "tab")
                {
                    if (!skipping) sb.Append('\t');
                }
                else if (word is "fonttbl" or "colortbl" or "stylesheet" or "info" or "generator"
                    or "pict" or "object" or "themedata" or "datastore" or "listtable" or "revtbl")
                {
                    // Mark the group we are CURRENTLY inside (the one this control word just
                    // opened into) as non-text — everything until its matching '}' is skipped.
                    if (groupSkip.Count > 0)
                    {
                        groupSkip.Pop();
                        groupSkip.Push(true);
                    }
                    skipping = groupSkip.Count > 0 && groupSkip.Peek();
                    // Recompute properly: skipping is true if ANY enclosing group is a skip group.
                    skipping = groupSkip.Any(s => s);
                }
                continue;
            }
            if (c == '{')
            {
                groupSkip.Push(skipping); // new group inherits the current skip state
                i++;
                continue;
            }
            if (c == '}')
            {
                if (groupSkip.Count > 0)
                    groupSkip.Pop();
                skipping = groupSkip.Any(s => s);
                i++;
                continue;
            }
            if (!skipping)
                sb.Append(c);
            i++;
        }
        return sb.ToString();
    }

    private static string ReadFileCappedChars(string path, int maxChars)
    {
        using var sr = new StreamReader(ReadOnlyOpen.Open(path), Encoding.Latin1); // RTF control layer is 7-bit ASCII; Latin1 keeps byte-for-byte fidelity for \'hh handling
        var buffer = new char[maxChars];
        var n = sr.Read(buffer, 0, buffer.Length);
        return new string(buffer, 0, n);
    }

    // ---- plain text / CSV / config: a bounded partial read, never the whole file ----------------

    private static Fact ExtractPlainText(string moduleId, string path, string? containerPath, int depth)
    {
        using var sr = new StreamReader(ReadOnlyOpen.Open(path), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        var buffer = new char[MaxExtractedTextChars];
        var n = sr.Read(buffer, 0, buffer.Length);
        var truncated = !sr.EndOfStream;
        var text = new string(buffer, 0, n);
        return BuildFact(moduleId, path, "text", "plaintext", text, truncated, null, null, containerPath, depth, null, probabilistic: false);
    }

    // ---- EML (MimeKit): body + bounded-depth attachment recursion -----------------------------

    private static async Task<IReadOnlyList<Fact>> ExtractEmlAsync(
        string moduleId, string path, CollectionContext context, string scratchDir, string? containerPath, int depth, OcrBudget ocrBudget, CancellationToken ct)
    {
        MimeKit.MimeMessage message;
        using (var stream = ReadOnlyOpen.Open(path))
            message = await MimeKit.MimeMessage.LoadAsync(stream, ct);

        var body = message.TextBody ?? StripHtml(message.HtmlBody) ?? "";
        var (capped, truncated) = CapText(body);
        var facts = new List<Fact>
        {
            BuildFact(moduleId, path, "eml", "mimekit-eml", capped, truncated, null, null, containerPath, depth, null, probabilistic: false),
        };

        if (depth < MaxRecursionDepth)
            await RecurseAttachmentsAsync(moduleId, message.Attachments.OfType<MimeKit.MimePart>().Where(p => p.Content is not null), path, context, scratchDir, depth, facts, ocrBudget, ct,
                nameOf: p => SafeName(p.FileName),
                writeTo: async (p, dest) => { await using var outStream = File.Create(dest); await p.Content!.DecodeToAsync(outStream, ct); });

        return facts;
    }

    // ---- MSG (MsgReader): body + bounded-depth attachment recursion ---------------------------

    private static async Task<IReadOnlyList<Fact>> ExtractMsgAsync(
        string moduleId, string path, CollectionContext context, string scratchDir, string? containerPath, int depth, OcrBudget ocrBudget, CancellationToken ct)
    {
        // LOW-2 hardening: an explicit read-only, share-permissive FileStream (matching every other
        // extractor in this file) rather than trusting Storage.Message(string)'s own internal open
        // mode/sharing defaults.
        using var stream = ReadOnlyOpen.Open(path);
        using var msg = new MsgReader.Outlook.Storage.Message(stream, FileAccess.Read);
        var body = !string.IsNullOrEmpty(msg.BodyText) ? msg.BodyText : StripHtml(msg.BodyHtml) ?? "";
        var (capped, truncated) = CapText(body);
        var facts = new List<Fact>
        {
            BuildFact(moduleId, path, "msg", "msgreader", capped, truncated, null, null, containerPath, depth, null, probabilistic: false),
        };

        if (depth < MaxRecursionDepth)
        {
            var attachments = msg.Attachments.OfType<MsgReader.Outlook.Storage.Attachment>();
            await RecurseAttachmentsAsync(moduleId, attachments, path, context, scratchDir, depth, facts, ocrBudget, ct,
                nameOf: a => SafeName(a.FileName),
                writeTo: async (a, dest) => await File.WriteAllBytesAsync(dest, a.Data, ct));
        }

        return facts;
    }

    private static async Task RecurseAttachmentsAsync<T>(
        string moduleId, IEnumerable<T> attachments, string containerPath, CollectionContext context, string scratchDir,
        int depth, List<Fact> facts, OcrBudget ocrBudget, CancellationToken ct, Func<T, string?> nameOf, Func<T, string, Task> writeTo)
    {
        var count = 0;
        foreach (var attachment in attachments)
        {
            var name = nameOf(attachment);
            if (!IsSupported(name))
                continue;
            if (count >= MaxAttachmentsPerContainer)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: only some attachments of {Path.GetFileName(containerPath)} were opened. '{containerPath}' has more than {MaxAttachmentsPerContainer} extractable " +
                    "attachments; the remaining ones were not opened, to keep the work bounded.");
                break;
            }
            count++;

            var tempPath = Path.Combine(scratchDir, Guid.NewGuid().ToString("N") + "_" + SafeName(name)!);
            try
            {
                await writeTo(attachment, tempPath);
                // Same OcrBudget instance flows into every attachment (and ITS attachments, one
                // level deeper) — MEDIUM-1: the clock is shared across the whole tree, not reset
                // per attachment.
                var nested = await ExtractAsync(moduleId, tempPath, context, scratchDir, depth + 1, containerPath, ct, ocrBudget);
                facts.AddRange(nested);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: attachment '{name}' of '{containerPath}' could not be opened or read ({ex.GetType().Name}: {ex.Message}).");
            }
            finally
            {
                TryDelete(tempPath);
            }
        }
    }

    // ---- standalone raster image -> Tier 2 OCR directly -----------------------------------------

    private static async Task<Fact> ExtractImageAsync(string moduleId, string path, CollectionContext context, string scratchDir, string? containerPath, int depth, OcrBudget ocrBudget, CancellationToken ct)
    {
        // MEDIUM-1 hardening: skip OCR outright once this top-level file's aggregate budget is
        // spent — a crafted mail with dozens of image attachments must not run unbounded OCR just
        // because each individual image's own OcrSidecarRunner call is "only" 60s.
        if (ocrBudget.Exhausted)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: '{path}' OCR skipped — the {AggregateOcrBudgetPerTopLevelFile.TotalSeconds:0}s " +
                "aggregate per-top-level-file OCR budget was already exhausted by earlier work in this " +
                "file's own attachment tree.");
            return BuildFact(moduleId, path, "image", "ocr-tesseract", null, false, 1, null, containerPath, depth,
                "aggregate per-file/container OCR time budget exhausted before this image could be OCR'd", probabilistic: false);
        }

        // R3-9: the scratch dir is what enables the screening pass. Passing it is not optional
        // plumbing — without it the screen is dead code, which is precisely how four features in this
        // codebase came to be correctly implemented and never once run.
        var result = await OcrSidecarRunner.OcrImageAsync(moduleId, path, context, scratchDir, ct);
        return result.Error is not null && result.Text is null
            ? BuildFact(moduleId, path, "image", "ocr-tesseract", null, false, 1, null, containerPath, depth, result.Error, probabilistic: false)
            : BuildFact(moduleId, path, "image", "ocr-tesseract", result.Text, result.Truncated, 1, result.Confidence, containerPath, depth, null, probabilistic: true);
    }

    // ---- shared helpers -------------------------------------------------------------------------

    private static readonly Regex HtmlTagRegex = new("<[^>]*>", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static string? StripHtml(string? html) => string.IsNullOrEmpty(html) ? null : HtmlTagRegex.Replace(html, " ");

    private static string? SafeName(string? name)
    {
        if (string.IsNullOrEmpty(name))
            return null;
        var stripped = string.Concat(Path.GetFileName(name).Where(c => !Path.GetInvalidFileNameChars().Contains(c)));
        return stripped.Length == 0 ? null : stripped;
    }

    private static IReadOnlyList<Fact> Single(Fact fact) => new[] { fact };

    private static Fact Degraded(string moduleId, string path, string format, string? containerPath, int depth, string error) =>
        BuildFact(moduleId, path, format, "none", null, false, null, null, containerPath, depth, error, probabilistic: false);

    /// <summary>HIGH-1 hardening: the degraded fact <c>ContentExtractionModule.CollectAsync</c>
    /// emits for a file whose extraction blew its caller-side per-file wall-clock deadline — same
    /// fact shape every other degrade uses, so the report/analyzer treat a timeout no differently
    /// from an ordinary parse failure. Public entry point into this internal class's fact-building
    /// machinery for exactly this one caller.</summary>
    public static Fact TimeoutDegradedFact(string moduleId, string path, TimeSpan deadline) =>
        Degraded(moduleId, path, FormatFor(path) ?? "unknown", containerPath: null, depth: 0,
            $"extraction timed out after {deadline.TotalSeconds:0}s — possible malformed/hostile container (e.g. a crafted OLE2/CFB directory cycle)");

    /// <summary>
    /// The one fact shape this whole module ever emits (§6 Q7 fact schema). <c>text_content</c>
    /// carries the tagged <c>sensitive=true</c> marker used elsewhere in this codebase
    /// (crossplatform/EncryptionDetectionModule.cs's BitLocker recovery-password fact) so a reader
    /// of facts.json can tell this field is a document-body excerpt, not routine metadata — that
    /// marker is informational provenance only; it does NOT drive any masking (see below).
    ///
    /// Product decision (LOCKED, final — supersedes two earlier drafts of this comment: first
    /// "exclude it from the report", then "mask by default, reveal on click"): the on-screen
    /// report shows EVERYTHING in cleartext — <c>text_content</c>, PII, and credential fields
    /// (Wi-Fi/recovery passwords) all render unmasked in the table cell and detail view
    /// (report-template/src/modules/facts-table.js has no masking mechanism left at all). Masking
    /// is now an EXPORT-time-only concern: the CSV and JSON exports (export.js) mask CREDENTIAL-
    /// shaped fields ONLY (<c>data.js</c>'s <c>CREDENTIAL_KEY_PATTERN</c>,
    /// password/passphrase/secret/key) — <c>text_content</c> and PII export in cleartext too, same
    /// as the screen. Accepted size tradeoff: a Lab-Mode scan over many/large documents embeds a
    /// correspondingly larger (each file capped at <see cref="MaxExtractedTextChars"/>)
    /// report.html — single-file offline HTML has no server to lazy-load from, so on-screen
    /// cleartext rendering requires the bytes to already be in the file; Lab reports are opened on
    /// an HQ workstation, not carried on the collection USB, so this is a deliberate Lab-Mode-only
    /// tradeoff, not a bug.
    /// </summary>
    private static Fact BuildFact(
        string moduleId, string path, string format, string method, string? text, bool truncated,
        int? pageCount, double? ocrConfidence, string? containerPath, int depth, string? extractionError, bool probabilistic, bool heuristic = false)
    {
        // Gateway #9 fix round: a body that is not readable text must never be rendered as a string.
        // The case that forced this was a `passphrase.json` whose content is a raw key blob — the
        // report printed it as "\0\0007~…", which is unreadable, misleading (it looks like an
        // extraction bug, not a key), and wastes a row. A binary or ciphertext body is replaced by
        // the two things that ARE meaningful about it: its SHA-256, and a hex view of its head.
        var contentClass = ContentSanitizer.Classify(text, out var contentReason);
        string? sha256 = null;
        string? hexPreview = null;
        if (contentClass != ContentClass.Text)
        {
            (sha256, hexPreview) = ContentSanitizer.HashAndPreview(path);
            text = null;
        }
        else if (text is not null)
        {
            text = ContentSanitizer.Sanitize(text);
        }

        var fields = new Dictionary<string, string?>
        {
            ["path"] = path,
            // The parent directory as its own field. `path` is unique per fact and therefore useless
            // as a filter facet, but "which folder did this come from" is the first cut an
            // investigator makes over a document corpus — and being low-cardinality, it qualifies as
            // one automatically in the report's filter bar.
            ["directory"] = Path.GetDirectoryName(path),
            ["format"] = format,
            ["extraction_method"] = method,
            ["text_content"] = text,
            ["content_class"] = contentClass switch
            {
                ContentClass.Binary => "BINARY / ENCRYPTED_BLOB",
                ContentClass.EncryptedBlob => "BINARY / ENCRYPTED_BLOB",
                _ => null,
            },
            ["content_class_reason"] = contentReason,
            ["sha256"] = sha256,
            ["hex_preview"] = hexPreview,
            ["truncated"] = truncated.ToString(),
            ["page_count"] = pageCount?.ToString(),
            ["ocr_confidence"] = ocrConfidence?.ToString("F1", CultureInfo.InvariantCulture),
            ["extraction_error"] = extractionError,
            ["container_path"] = containerPath,
            ["container_depth"] = containerPath is null ? null : depth.ToString(),
            ["sensitive"] = "true",
        };
        if (probabilistic)
            fields["probabilistic_transcription"] = "true";
        // Legacy OLE2 DOC/PPT (§6 Q9 honesty posture, the OCR caveat's sibling): a bounded
        // printable-run heuristic over raw stream bytes, NOT a structured binary-format parse —
        // flagged so the report/analyst never mistakes this for word-processor-fidelity text.
        if (heuristic)
            fields["heuristic_extraction"] = "true";

        return new Fact(moduleId, "Document Content", FactClassification.SystemContextMetric, fields);
    }

    // Shared with OcrSidecarRunner (code-review FIX #6 dedup — one best-effort scratch-purge
    // helper, not two verbatim copies) — internal, not private, so it can cross that file boundary
    // within ForenSight.Modules.Common without a third micro-file just for one method.
    internal static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { /* best-effort scratch purge */ }
    }
}
