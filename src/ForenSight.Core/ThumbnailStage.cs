using SixLabors.ImageSharp;
using SixLabors.ImageSharp.Formats.Gif;
using SixLabors.ImageSharp.Formats.Tiff;
using SixLabors.ImageSharp.Metadata;
using SixLabors.ImageSharp.Metadata.Profiles.Exif;
using SixLabors.ImageSharp.Processing;

namespace ForenSight.Core;

/// <summary>One PDF hit to preview: the file, the value plus snippet that locate the match, and the 1-based page the analyzer already found it on (0 = unknown).</summary>
public sealed record PdfRenderRequest(string PdfPath, string? MatchedValue, string? Snippet, int FirstPage = 0);

/// <summary>The operator's volume rule for one file path (MountBoundary, in Modules), built once per scan for the --target. Injected like <see cref="PdfPageRenderDelegate"/>.</summary>
public delegate Func<string, bool> TargetVolumeRuleDelegate(string targetPath, HostOs os);

/// <summary>A PDF page preview written to <c>thumbs/</c> (RelativeFile, page pixel size, optional <c>matchRegion</c> in those pixels), or why not (FailReason).</summary>
public sealed record PdfRenderResult(string? RelativeFile, int Width, int Height, string? MatchRegion, string? FailReason);

/// <summary>
/// Gateway #16 §A.1 Option A: the PDF page render path. It lives in Modules (PdfPig, the signed acquirer
/// manifest and the sidecar helper all live there) and Core must not reference Modules, so it is injected
/// like <see cref="NoiseClassifierDelegate"/>. One call per scan: returns one result per request, in order,
/// writes only into <paramref name="thumbsDir"/> and its own purged work folder beside it, and never throws.
/// </summary>
public delegate IReadOnlyList<PdfRenderResult> PdfPageRenderDelegate(
    IReadOnlyList<PdfRenderRequest> requests, string thumbsDir, string sidecarBaseDirectory, FootprintLog footprint, int workers, CancellationToken cancellationToken);

/// <summary>
/// Gateway #16 (docs/decisions/critical-hits-thumbnails.md §5 Option B, §6.1 LOCKED) — the
/// post-analyzer, pre-write thumbnail pass. NOT a collector and NOT an analyzer: it runs once in
/// <see cref="ScanRunner"/> after every analyzer has finished (so <see cref="Fact.Severity"/> is
/// final) and before facts.json/report.html are serialized, and it scores nothing — it only attaches
/// a rendered preview to facts an analyzer ALREADY flagged.
///
/// Qualifying subset (amended 2026-11-12): <see cref="Severity.Medium"/> and above AND a <c>path</c>
/// field pointing at a file that exists — Medium only when the file has an image extension. PDFs (any
/// Medium+ tier) go to the injected <see cref="PdfPageRenderDelegate"/>; without one, or when its helper is
/// not in the signed manifest, they keep the snippet card. Volume/process/socket-level Critical facts carry
/// no <c>path</c> and are never touched. This is NOT a "thumbnail every image on the target" pass.
///
/// Output: one preview file per distinct source under <c>&lt;output&gt;/thumbs/</c>, referenced by
/// <see cref="FileField"/> in the fact's <see cref="Fact.Fields"/>. <see cref="ThumbnailField"/>
/// (base64) is added later, to report.html's copy only, by <see cref="ReportBudget.InlineThumbnails"/>.
/// On ANY failure the fact carries neither key (absent, not null).
///
/// HOSTILE INPUT (§4.6): every byte decoded here is seized-media/attacker-controlled. Belts — a
/// source-byte cap, a declared-pixel cap enforced from the header via <see cref="Image.Identify(Stream)"/>
/// BEFORE any full decode, forced first-frame-only decoding (security-audit gate round 2 — see
/// <see cref="FirstFrameOnly"/>), a per-file wall-clock watchdog (see <see cref="RenderDeadline"/>),
/// a total-embedded-bytes budget across the whole scan (see <see cref="MaxTotalEmbeddedBytes"/>), and
/// per-file (never per-batch) exception containment. One malicious file loses its own thumbnail and
/// nothing else — it never aborts the report.
///
/// AOT: ImageSharp 2.1.11 is pure-managed (no native assets) but its NativeAOT trim-compatibility is
/// UNVERIFIED under `dotnet publish -p:PublishAot=true`, exactly like the NPOI/PdfPig parsers
/// (§17 packaging item). Verified under normal JIT.
/// </summary>
public static class ThumbnailStage
{
    /// <summary>Footprint/module id this stage discloses its target reads under.</summary>
    public const string ModuleId = "report.thumbnails";

    /// <summary>Field key carrying the base64 payload (no <c>data:</c> prefix).</summary>
    public const string ThumbnailField = "ThumbnailBase64";

    /// <summary>Field key carrying the media type of <see cref="ThumbnailField"/> —
    /// <c>image/jpeg</c> or <c>image/png</c>. Emitted together with it, never alone.</summary>
    public const string MimeField = "ThumbnailMime";

    public const string ExifMakeField = "ExifMake";
    public const string ExifModelField = "ExifModel";
    public const string ExifOwnerNameField = "ExifOwnerName";
    public const string ExifSerialNumberField = "ExifSerialNumber";

    private const int MaxExifFieldLength = 256;

    /// <summary>Source-size ceiling checked BEFORE any decode is attempted (§4.6 belt 1, §6.1.4).
    /// 25 MB is generous for a photo/screenshot — a flagged file above it is skipped (disclosed, no
    /// thumbnail) rather than allowed to dominate report-generation time on a target with many large
    /// flagged images. Raise only with a measured reason.</summary>
    private const long MaxSourceBytes = 25L * 1024 * 1024;

    /// <summary>Declared-canvas ceiling read from the image HEADER before the full decode (§4.6
    /// belt 2). 40 megapixels comfortably clears any real camera/screenshot image while rejecting the
    /// classic bomb (e.g. a few-KB PNG declaring 60000x60000 = 3.6 gigapixels, ~14GB decoded).</summary>
    private const long MaxSourcePixels = 40_000_000;

    /// <summary>Longest edge of the emitted thumbnail (raised from 200 to 640px on 2026-11-11; JPEG uses the ImageSharp default, q75).</summary>
    private const int MaxEdge = 640;

    /// <summary>
    /// Security-audit gate (Gateway #16 round 2, blocking finding #3): a <see cref="File.Exists"/> +
    /// <see cref="FileStream"/> open on a FIFO with no writer, or a hung network mount for a live
    /// target, blocks inside the OS <c>open(2)</c> syscall with NO cooperative cancellation possible —
    /// a <see cref="CancellationToken"/> cannot interrupt a blocking syscall already in flight. This is
    /// the identical unmitigable-hang shape this codebase already solved for OpenMcdf's CFB
    /// directory-cycle infinite loop (<c>LnkJumpListCollector.RunCfbParseWithWatchdog</c> /
    /// <c>ContentExtractionModule</c>'s own CFB watchdog) — the same fix is reused here, not
    /// reinvented: the whole open+decode runs on a background <see cref="Task"/> with a hard
    /// wall-clock deadline. Past the deadline the Task is abandoned (its eventual fault is observed so
    /// it can never surface as an unobserved-task-exception crash later) and this ONE file is skipped,
    /// disclosed, and the scan moves on.
    /// </summary>
    internal static TimeSpan RenderDeadline = TimeSpan.FromSeconds(10);   // test-raised like MaxTotalEmbeddedBytes; a loaded CI runner can starve the pool past 10 s

    /// <summary>
    /// Security-audit gate (Gateway #16 round 2, blocking finding #1): <see cref="Image.Identify(Stream)"/>'s
    /// declared <c>Width</c>/<c>Height</c> are the FIRST-FRAME/logical-screen dimensions only —
    /// ImageSharp 2.1.x exposes no frame count from a header-only sniff. A multi-frame GIF/TIFF decodes
    /// EVERY frame on <see cref="Image.Load(Stream)"/> regardless of what <c>Identify</c> reported, so
    /// <see cref="MaxSourcePixels"/> measured one frame while <c>Load</c> allocated N of them — verified
    /// PoC: a 1.6MB / 36-declared-megapixel GIF decoded 2.16 BILLION actual pixels across 60 frames,
    /// 12.5s CPU, 1.5GB RSS, comfortably inside both belts as originally written. A thumbnail is a
    /// single still by definition, so forcing first-frame-only decoding for the two multi-frame formats
    /// this stage can reach loses nothing and closes the gap at its root (the wrong quantity was being
    /// measured) rather than bolting on a separate frame-count re-check.
    /// </summary>
    internal static readonly Configuration FirstFrameOnly = CreateFirstFrameOnlyConfiguration();

    /// <summary>
    /// Security-audit gate (Gateway #16 round 2, medium finding #4): the per-file caps above bound ONE
    /// thumbnail; nothing bounded how MANY qualifying facts a scan could produce. Hash-set-match facts
    /// are cheap to mass-produce on a seized device (plant N flagged images), and each embedded
    /// thumbnail is materialized three times downstream (in-memory <c>allFacts</c>, facts.json,
    /// report.html) — thousands of ~150KB base64 payloads inflates the report into the GB range and can
    /// OOM the analyst's browser. A total-embedded-BYTES budget, not a total-count budget, since output
    /// SIZE is what actually threatens memory, not fact count — mirrors the disclosed-not-silent
    /// soft-cap pattern this codebase already uses elsewhere (<c>HashsetLoader.MaxHashsetEntries</c>,
    /// <c>--index-soft-cap-mb</c>). Once exceeded, remaining qualifying facts fall back to badge-only
    /// rows (no thumbnail attempted) for the rest of this scan — disclosed once, not per-fact.
    /// </summary>
    // internal + mutable (not const) purely as a test seam — same idiom as
    // HashsetLoader.MaxHashsetFileBytes/MaxHashsetEntries: tests temporarily lower this to prove the
    // budget-cutoff path deterministically and fast, without materializing dozens of MB of real
    // thumbnails. Production callers never touch this.
    internal static long MaxTotalEmbeddedBytes = 64L * 1024 * 1024;

    private static Configuration CreateFirstFrameOnlyConfiguration()
    {
        var config = Configuration.Default.Clone();
        config.ImageFormatsManager.SetDecoder(GifFormat.Instance, new GifDecoder { DecodingMode = FrameDecodingMode.First });
        config.ImageFormatsManager.SetDecoder(TiffFormat.Instance, new TiffDecoder { DecodingMode = FrameDecodingMode.First });
        return config;
    }

    /// <summary>Field key: the preview's path relative to the output folder (<c>thumbs/&lt;id&gt;.jpg</c>), on every fact whose file rendered.</summary>
    public const string FileField = "ThumbnailFile";

    /// <summary>Field keys: the SOURCE image's pixel size, so a <c>matchRegion</c> in source pixels can be overlaid on the scaled preview.</summary>
    public const string SourceWidthField = "ThumbnailSourceWidth";
    public const string SourceHeightField = "ThumbnailSourceHeight";

    /// <summary>Field keys: UTF-16 offset and length of the match inside <c>contextSnippet</c> (JS string indexing), for the snippet card.</summary>
    public const string SnippetStartField = "snippetMatchStart";
    public const string SnippetLengthField = "snippetMatchLength";

    /// <summary>Folder under the operator's output folder that holds every rendered preview, uncapped.</summary>
    public const string ThumbsFolder = "thumbs";

    /// <summary>Field key: JSON <c>[{"path","file","w","h"}]</c>, the other pictures a hit's value was seen in (loaded from <c>thumbs/</c>, never embedded); at most <see cref="MaxStrip"/>.</summary>
    public const string StripField = "ThumbnailStrip";
    public const int MaxStrip = 12;

    /// <summary>Field key: the match's box(es) on the preview, <c>x,y,w,h[;…]</c> in source pixels (for a PDF, the rendered page's pixels).</summary>
    public const string MatchRegionField = "matchRegion";

    /// <summary>The FailReason a <see cref="PdfPageRenderDelegate"/> returns when its helper's digest is not pinned in the signed acquirer manifest.</summary>
    public const string PdfHelperUntrusted = "PDF render helper not in signed manifest";

    // Extensions ImageSharp 2.1 decodes; a Medium hit is only opened when its file carries one (High+ keeps the any-extension probe for renamed images).
    private static readonly HashSet<string> ImageExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".gif", ".bmp", ".dib", ".tif", ".tiff", ".webp", ".tga", ".pbm", ".pgm", ".ppm" };

    private static readonly System.Text.RegularExpressions.Regex WhitespaceRun = new(@"\s+");

    /// <summary>
    /// Amendment 2026-11-12: renders a preview for every file behind a Medium/High/Critical hit,
    /// writes each one ONCE (per distinct source path) to <c>&lt;outputDirectory&gt;/thumbs/</c> and
    /// references it from every fact on that path via <see cref="FileField"/>. Nothing is embedded
    /// here: <see cref="ReportBudget.InlineThumbnails"/> inlines the capped, most-severe subset into
    /// report.html only, so facts.json and case.sqlite stay free of base64. Also stamps
    /// <see cref="SnippetStartField"/>/<see cref="SnippetLengthField"/> on hits that carry a snippet.
    /// Renders run in parallel (<paramref name="workers"/>); footprint lines are recorded afterwards
    /// in input order so the log is deterministic. Runs in Live Triage and Lab Mode alike.
    /// </summary>
    public static List<Fact> Attach(IReadOnlyList<Fact> facts, FootprintLog footprint, string outputDirectory, int workers, CancellationToken cancellationToken,
        PdfPageRenderDelegate? pdfRenderer = null, string? sidecarBaseDirectory = null, Func<string, bool>? onTargetVolume = null)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(footprint);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var result = new List<Fact>(facts.Count);
        var byPath = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        // PDF hits keyed by (path, matched value): each value may sit on a different page, so each gets its own page and region.
        var pdfGroups = new Dictionary<(string Path, string Value), List<int>>();
        int pdfHits = 0, hits = 0;
        var refusals = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var stripRefusals = new SortedDictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < facts.Count; i++)
        {
            var fact = facts[i];
            if (!IsScoredHit(fact))
            {
                result.Add(fact);
                continue;
            }
            hits++;
            result.Add(WithSnippetOffsets(fact));
            if (fact.Fields.GetValueOrDefault("alsoFoundAt") is { Length: > 0 } also)
            {
                var n = 0;   // a marked index (~i) queues the path for the strip only, not as the hit's own preview
                foreach (var p in ScanRunner.AlsoFoundAtPaths(also))
                {
                    if (n >= MaxStrip) break;
                    if (!ImageExtensions.Contains(Path.GetExtension(p))) continue;
                    if (RefusePreview(fact, p, onTargetVolume) is { } why) { stripRefusals[why] = stripRefusals.GetValueOrDefault(why) + 1; continue; }
                    n++;
                    if (!byPath.TryGetValue(p, out var sl)) byPath[p] = sl = new List<int>();
                    sl.Add(~i);
                }
            }
            if (!fact.Fields.TryGetValue("path", out var path) || string.IsNullOrWhiteSpace(path))
                continue;
            if (RefusePreview(fact, path, onTargetVolume) is { } refused)
            {
                refusals[refused] = refusals.GetValueOrDefault(refused) + 1;
                continue;
            }
            var ext = Path.GetExtension(path);
            if (ext.Equals(".pdf", StringComparison.OrdinalIgnoreCase))
            {
                pdfHits++;
                var key = (path, fact.Fields.GetValueOrDefault("matchedValue") ?? "");
                if (!pdfGroups.TryGetValue(key, out var group))
                    pdfGroups[key] = group = new List<int>();
                group.Add(i);
                continue;
            }
            if (fact.Severity == Severity.Medium && !ImageExtensions.Contains(ext))
                continue; // a Medium text/doc hit has no image to preview: not opened at all
            if (!byPath.TryGetValue(path, out var list))
                byPath[path] = list = new List<int>();
            list.Add(i);
        }

        var paths = byPath.Keys.ToArray();
        var outcomes = new RenderOutcome[paths.Length];
        var thumbsDir = Path.Combine(Path.GetFullPath(outputDirectory), ThumbsFolder);
        var degree = Math.Max(1, workers);
        Parallel.For(0, paths.Length, new ParallelOptions { MaxDegreeOfParallelism = degree, CancellationToken = cancellationToken },
            k => outcomes[k] = RenderToFile(paths[k], thumbsDir));

        int written = 0, factsWithFile = 0;
        var strips = new Dictionary<int, List<object>>();
        var failures = new SortedDictionary<string, int>(StringComparer.Ordinal);
        for (var k = 0; k < paths.Length; k++)
        {
            var o = outcomes[k];
            if (o.Disclose is { } line)
                footprint.Record(FootprintKind.Other, ModuleId, line);
            if (o.FailReason is { } reason)
                failures[reason] = failures.GetValueOrDefault(reason) + 1;
            if (o.RelativeFile is null && (o.ExifFields is null || o.ExifFields.Count == 0))
                continue;
            if (o.RelativeFile is not null)
                written++;
            foreach (var i in byPath[paths[k]])
            {
                if (i < 0)
                {
                    if (o.RelativeFile is not null)
                    {
                        if (!strips.TryGetValue(~i, out var sl)) strips[~i] = sl = new List<object>();
                        sl.Add(new { path = paths[k], file = o.RelativeFile, w = o.Width, h = o.Height });
                    }
                    continue;
                }
                var fields = new Dictionary<string, string?>(result[i].Fields);
                if (o.RelativeFile is not null)
                {
                    fields[FileField] = o.RelativeFile;
                    fields[MimeField] = o.Mime;
                    fields[SourceWidthField] = o.Width.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    fields[SourceHeightField] = o.Height.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    factsWithFile++;
                }
                if (o.ExifFields is not null)
                    foreach (var (key, value) in o.ExifFields)
                        fields[key] = value;
                result[i] = result[i] with { Fields = fields };
            }
        }

        foreach (var (i, list) in strips)
            result[i] = result[i] with { Fields = new Dictionary<string, string?>(result[i].Fields) { [StripField] = System.Text.Json.JsonSerializer.Serialize(list) } };

        var pdfLine = AttachPdfPreviews(result, pdfGroups, pdfHits, thumbsDir, sidecarBaseDirectory, pdfRenderer, footprint, degree, cancellationToken);

        footprint.Record(FootprintKind.Other, ModuleId,
            $"Match previews: {hits:N0} Medium, High or Critical matches; {paths.Length:N0} distinct files " +
            $"qualified for an image preview and each was read at most once; {written:N0} previews written to '{ThumbsFolder}/' inside " +
            $"the output folder (no limit; never the target), referenced by {factsWithFile:N0} artifacts; {strips.Values.Sum(l => l.Count):N0} 'seen in' strip pictures on {strips.Count:N0} matches (up to {MaxStrip} each, read from '{ThumbsFolder}/', not embedded; a strip picture can come from a place where the value occurred at Low severity, or from a byte-identical copy of the matched file). Not rendered: " +
            (failures.Count == 0 ? "none" : string.Join("; ", failures.Select(f => $"{f.Value:N0} {f.Key}"))) + ". " +
            pdfLine + " Medium matches in files that are not images or PDFs are not opened. " +
            (refusals.Count == 0 ? "" : "Previews refused without opening the path (a matched path can be device data naming a share or another drive): " +
                string.Join("; ", refusals.Select(r => $"{r.Value:N0} matches {r.Key}")) + ". ") +
            string.Concat(stripRefusals.Select(r => $"{r.Value:N0} strip paths refused ({r.Key}). ")) +
            $"Took {clock.Elapsed.TotalSeconds:F1} s on up to {degree} worker threads.");
        return result;
    }

    /// <summary>Previews for carved pictures and PDFs, read from this run's own <c>carved/</c> folder, never from the target.</summary>
    public static List<Fact> AttachRecovered(IReadOnlyList<Fact> facts, FootprintLog footprint, string outputDirectory, int workers, CancellationToken cancellationToken,
        PdfPageRenderDelegate? pdfRenderer = null, string? sidecarBaseDirectory = null)
    {
        var result = facts.ToList();
        var carved = Path.Combine(Path.GetFullPath(outputDirectory), "carved");
        var thumbsDir = Path.Combine(Path.GetFullPath(outputDirectory), ThumbsFolder);
        var pictures = new List<(int Index, string Path)>();
        var pdfs = new Dictionary<(string Path, string Value), List<int>>();
        for (var i = 0; i < result.Count; i++)
        {
            if (result[i].ModuleId != "crossplatform.carving" || result[i].Fields.GetValueOrDefault("relative_path") is not { Length: > 0 } rel) continue;
            var body = Path.Combine(carved, Path.GetFileName(rel));   // the file name only, so a row can never name a path outside carved/
            if (result[i].SubArtifact == "Recovered Pictures") pictures.Add((i, body));
            else if (Path.GetExtension(body).Equals(".pdf", StringComparison.OrdinalIgnoreCase)) pdfs[(body, "")] = new List<int> { i };
        }
        if (pictures.Count + pdfs.Count == 0) return result;

        var outcomes = new RenderOutcome[pictures.Count];
        Parallel.For(0, pictures.Count, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, workers), CancellationToken = cancellationToken },
            k => outcomes[k] = RenderToFile(pictures[k].Path, thumbsDir));
        for (var k = 0; k < outcomes.Length; k++)
            if (outcomes[k] is { RelativeFile: { } file } o)
                result[pictures[k].Index] = result[pictures[k].Index] with
                {
                    Fields = new Dictionary<string, string?>(result[pictures[k].Index].Fields)
                    {
                        [FileField] = file, [MimeField] = o.Mime,
                        [SourceWidthField] = o.Width.ToString(System.Globalization.CultureInfo.InvariantCulture), [SourceHeightField] = o.Height.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    },
                };
        var pdfLine = pdfs.Count == 0 ? "" : " " + AttachPdfPreviews(result, pdfs, pdfs.Count, thumbsDir, sidecarBaseDirectory, pdfRenderer, footprint, Math.Max(1, workers), cancellationToken);
        var failed = outcomes.Where(o => o.RelativeFile is null).GroupBy(o => o.FailReason ?? "not rendered").Select(g => $"{g.Count():N0} {g.Key}").ToList();
        footprint.Record(FootprintKind.Other, ModuleId,
            $"Recovered file previews: {outcomes.Count(o => o.RelativeFile is not null):N0} of {pictures.Count:N0} recovered pictures and {pdfs.Values.Count(v => result[v[0]].Fields.ContainsKey(FileField)):N0} of {pdfs.Count:N0} recovered PDFs have a preview in '{ThumbsFolder}/'. " +
            $"They were read from the 'carved/' folder of this report, not from the target. Pictures without a preview: {(failed.Count == 0 ? "none" : string.Join("; ", failed))}.{pdfLine}");
        return result;
    }

    // §A.1 Option A: hands PDF hits to the injected renderer and stamps each fact; returns the footprint sentence.
    private static string AttachPdfPreviews(List<Fact> result, Dictionary<(string Path, string Value), List<int>> groups, int pdfHits, string thumbsDir,
        string? sidecar, PdfPageRenderDelegate? renderer, FootprintLog footprint, int workers, CancellationToken ct)
    {
        if (pdfHits == 0)
            return "No hit was inside a PDF.";
        if (renderer is null || string.IsNullOrEmpty(sidecar))
            return $"{pdfHits:N0} hit{(pdfHits == 1 ? "" : "s")} inside PDFs were not rendered — no PDF render helper is wired into this run — and show as a text-snippet card.";

        var keys = groups.Keys.ToArray();
        var requests = keys.Select(k => new PdfRenderRequest(k.Path, k.Value.Length == 0 ? null : k.Value,
            result[groups[k][0]].Fields.GetValueOrDefault("contextSnippet"),
            int.TryParse(result[groups[k][0]].Fields.GetValueOrDefault("firstPage"), System.Globalization.CultureInfo.InvariantCulture, out var fp) ? fp : 0)).ToArray();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        IReadOnlyList<PdfRenderResult> outcomes;
        try { outcomes = renderer(requests, thumbsDir, sidecar, footprint, workers, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return $"{pdfHits:N0} hit{(pdfHits == 1 ? "" : "s")} inside PDFs show as a text-snippet card: the PDF renderer failed as a whole ({ex.GetType().Name}).";
        }

        int rendered = 0;
        var failures = new SortedDictionary<string, int>(StringComparer.Ordinal);
        for (var k = 0; k < keys.Length; k++)
        {
            var o = k < outcomes.Count ? outcomes[k] : new PdfRenderResult(null, 0, 0, null, "no result returned");
            if (o.RelativeFile is null || !o.RelativeFile.StartsWith(ThumbsFolder + "/", StringComparison.Ordinal))
            {
                var reason = o.FailReason ?? "not rendered";
                failures[reason] = failures.GetValueOrDefault(reason) + groups[keys[k]].Count;
                continue;
            }
            foreach (var i in groups[keys[k]])
            {
                var fields = new Dictionary<string, string?>(result[i].Fields)
                {
                    [FileField] = o.RelativeFile,
                    [MimeField] = "image/jpeg",
                    [SourceWidthField] = o.Width.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    [SourceHeightField] = o.Height.ToString(System.Globalization.CultureInfo.InvariantCulture),
                };
                if (!string.IsNullOrEmpty(o.MatchRegion))
                    fields[MatchRegionField] = o.MatchRegion;
                result[i] = result[i] with { Fields = fields };
                rendered++;
            }
        }

        if (failures.Count == 1 && failures.ContainsKey(PdfHelperUntrusted))
            return $"{PdfHelperUntrusted}: {pdfHits:N0} PDF hits shown as snippets.";
        return $"PDF page previews: {rendered:N0} of {pdfHits:N0} hit{(pdfHits == 1 ? "" : "s")} inside PDFs got a page render ({keys.Length:N0} distinct file/value pair{(keys.Length == 1 ? "" : "s")}, " +
               $"{clock.Elapsed.TotalSeconds:F1} s); the rest show as a text-snippet card — " +
               (failures.Count == 0 ? "none failed" : string.Join("; ", failures.Select(f => $"{f.Value:N0} {f.Key}"))) + ".";
    }

    // Modules that opened the file at this path themselves; any other source's "path" is untrusted record content (a cookie path, a URL).
    private static readonly HashSet<string> FileReadingModules = new(StringComparer.Ordinal) { "crossplatform.contentextraction", "crossplatform.filecategory" };

    /// <summary>Why a hit's path must not be opened for a preview (null = allowed): it must come from a module that read that file, be a local
    /// fully-qualified path (no UNC, <c>//</c>, <c>\\?\UNC</c> or Windows network drive — opening one is a socket and an NTLM leak), and sit on the selected volume.</summary>
    internal static string? RefusePreview(Fact fact, string path, Func<string, bool>? onTargetVolume)
    {
        if (!FileReadingModules.Contains(fact.Fields.GetValueOrDefault("sourceModuleId") ?? ""))
            return "whose source module did not itself read that file";
        if (!IsLocalFullyQualified(path))
            return "whose path is not a local, fully-qualified path (relative, UNC or network)";
        return onTargetVolume is not null && onTargetVolume(path) ? null : "whose path is not on the selected volume";
    }

    internal static bool IsLocalFullyQualified(string path)
    {
        if (!Path.IsPathFullyQualified(path))
            return false;
        var p = path.Replace('/', '\\');
        var device = p.StartsWith(@"\\?\", StringComparison.Ordinal) || p.StartsWith(@"\\.\", StringComparison.Ordinal);
        if (device)
            p = p[4..];   // only the drive-letter form of a device path is local; \\?\UNC\ is a share
        else if (p.StartsWith(@"\\", StringComparison.Ordinal))
            return false;
        if (!OperatingSystem.IsWindows())
            return !device && path.StartsWith('/');
        if (p.Length < 3 || !char.IsAsciiLetter(p[0]) || p[1] != ':' || p[2] != '\\')
            return false;
        try { return new DriveInfo(p[..1]).DriveType is not (DriveType.Network or DriveType.NoRootDirectory); }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException) { return false; }
    }

    // An analyzer-scored finding at Medium or above — the amended scope.
    private static bool IsScoredHit(Fact fact) =>
        fact.Severity is Severity.Medium or Severity.High or Severity.CriticalFde or Severity.CriticalIoc && fact.Fields is not null;

    /// <summary>Locates <c>matchedValue</c> inside <c>contextSnippet</c> (which is whitespace-collapsed and may lead with "…"),
    /// taking the occurrence nearest where the analyzer centred it. Absent when it cannot be found.</summary>
    internal static Fact WithSnippetOffsets(Fact fact)
    {
        if (!fact.Fields.TryGetValue("contextSnippet", out var snippet) || string.IsNullOrEmpty(snippet)
            || !fact.Fields.TryGetValue("matchedValue", out var matched) || string.IsNullOrWhiteSpace(matched))
            return fact;
        var needle = WhitespaceRun.Replace(matched, " ").Trim().TrimEnd('…');
        if (needle.Length == 0)
            return fact;
        var cmp = snippet.Contains(needle, StringComparison.Ordinal) ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        var expected = !snippet.StartsWith('…') && int.TryParse(fact.Fields.GetValueOrDefault("offset"), out var off)
            ? off : (snippet.Length - needle.Length) / 2;
        int best = -1;
        for (var at = snippet.IndexOf(needle, cmp); at >= 0; at = snippet.IndexOf(needle, at + 1, cmp))
            if (best < 0 || Math.Abs(at - expected) < Math.Abs(best - expected))
                best = at;
        if (best < 0)
            return fact;
        var fields = new Dictionary<string, string?>(fact.Fields)
        {
            [SnippetStartField] = best.ToString(System.Globalization.CultureInfo.InvariantCulture),
            [SnippetLengthField] = needle.Length.ToString(System.Globalization.CultureInfo.InvariantCulture),
        };
        return fact with { Fields = fields };
    }

    /// <summary>One file's render: the written preview (relative path) or why not, plus the footprint line to record (null = nothing was read).</summary>
    private readonly record struct RenderOutcome(string? RelativeFile, string? Mime, int Width, int Height, string? FailReason, string? Disclose, IReadOnlyDictionary<string, string?>? ExifFields);

    /// <summary>One decode attempt's result. <see cref="Opened"/> is true only once the
    /// <see cref="FileStream"/> constructor actually succeeded — distinguishes "read the file, decode
    /// failed" from "never got a handle at all" (security-audit gate, low finding #5).</summary>
    private readonly record struct DecodeOutcome(byte[]? Bytes, string? Mime, int Width, int Height, bool Opened, string Detail, string? FailReason, IReadOnlyDictionary<string, string?>? ExifFields);

    /// <summary>Decodes under the <see cref="RenderDeadline"/> watchdog, writes the preview into
    /// <paramref name="thumbsDir"/> (the output folder, never the target), and builds the §4.5
    /// disclosure — one line per file actually attempted. This read is an ADDITIONAL target touch
    /// beyond whatever the emitting analyzer did, so it is disclosed, never silent.</summary>
    private static RenderOutcome RenderToFile(string path, string thumbsDir)
    {
        // A stat, not a read: a path whose file is gone (or a logical location) is counted, not disclosed — nothing was opened.
        if (!File.Exists(path))
            return new RenderOutcome(null, null, 0, 0, "file not present at render time", null, null);

        // LongRunning = a dedicated thread, so a parallel batch of watchdogged decodes never starves the pool into false timeouts.
        var task = Task.Factory.StartNew(() => Decode(path), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        if (!task.Wait(RenderDeadline))
        {
            _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
            return new RenderOutcome(null, null, 0, 0, "over the per-file time budget",
                $"Critical Hits thumbnail: attempted to open '{Sanitize(path)}' — exceeded the " +
                $"{RenderDeadline.TotalSeconds:0}s wall-clock time budget (a hung mount, a FIFO with no " +
                "writer, or a crafted multi-frame/oversized image are the realistic causes; a blocking " +
                "open(2)/decode has no cooperative-cancellation path once entered) — abandoned and " +
                "skipped, no thumbnail. The abandoned attempt may continue running on its own worker " +
                "thread until process exit (documented residual risk — same posture this codebase's " +
                "other CFB-parse watchdog already takes for the identical unmitigable-hang shape).", null);
        }

        var d = task.Result;
        string? relative = null, failReason = d.FailReason, detail = d.Detail;
        if (d.Bytes is not null)
        {
            // Name = hash of the source path: stable, collision-safe, and carries no target-controlled characters into the output folder.
            var name = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(path)))[..20].ToLowerInvariant()
                       + (d.Mime == "image/png" ? ".png" : ".jpg");
            try
            {
                Directory.CreateDirectory(thumbsDir);
                File.WriteAllBytes(Path.Combine(thumbsDir, name), d.Bytes);
                relative = ThumbsFolder + "/" + name;
                detail += $", written to {relative}";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failReason = "preview could not be written to the output folder";
                detail += $", but writing it to the output folder failed ({ex.GetType().Name}) — no preview";
            }
        }

        // Honest on both axes: only claim "opened" when a handle existed, and atime MAY move (no O_NOATIME on this path); mtime/ctime cannot.
        var verb = d.Opened ? "opened" : "attempted to open";
        var line = $"Critical Hits thumbnail: {verb} '{Sanitize(path)}' READ-ONLY for a bounded preview render " +
                   "(additional target read beyond the emitting analyzer's; may update the file's last-access " +
                   "time depending on OS/mount policy — no O_NOATIME-equivalent on this read path — mtime/ctime " +
                   $"unchanged) — {detail}.";
        return new RenderOutcome(relative, d.Mime, d.Width, d.Height, failReason, line, d.ExifFields);
    }

    /// <summary>R3-9: writes a long-edge-capped copy of <paramref name="sourcePath"/> to
    /// <paramref name="destPath"/>, for a caller that wants to hand a cheap proxy to an expensive
    /// consumer. Returns false (with <paramref name="reason"/> set) when the source cannot be decoded
    /// safely or is already within the cap — in which case the caller uses the original and loses
    /// nothing.
    ///
    /// It lives HERE, on the thumbnail stage, because this is the codebase's one audited image-decode
    /// path: the read-only share mode, the 25MB source-byte window, the 40-megapixel
    /// decompression-bomb cap and the <see cref="FirstFrameOnly"/> GIF/TIFF configuration were all
    /// argued through a security round against exactly this threat model (feeding a codec raw seized
    /// bytes). A second decoder elsewhere would be a second set of those guards to keep in step, and
    /// the first one to drift would be the one nobody re-audited.</summary>
    public static bool TryDownscale(string sourcePath, int maxEdge, string destPath, out string? reason)
        => TryDownscaleCore(sourcePath, maxEdge, img => img.SaveAsPng(destPath), out reason);

    /// <summary>Same guards and resize as the file overload, but the PNG proxy is returned in memory (no scratch write).</summary>
    public static bool TryDownscaleToPng(string sourcePath, int maxEdge, out byte[] png, out string? reason)
    {
        byte[]? captured = null;
        var ok = TryDownscaleCore(sourcePath, maxEdge, img => { using var ms = new MemoryStream(); img.SaveAsPng(ms); captured = ms.ToArray(); }, out reason);
        png = captured ?? Array.Empty<byte>();
        return ok;
    }

    private static bool TryDownscaleCore(string sourcePath, int maxEdge, Action<Image> save, out string? reason)
    {
        try
        {
            using var stream = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length == 0 || stream.Length > MaxSourceBytes)
            {
                reason = $"{stream.Length:N0} bytes is outside the 0 < n <= {MaxSourceBytes / (1024 * 1024)}MB decode window";
                return false;
            }

            var info = Image.Identify(FirstFrameOnly, stream);
            if (info is null) { reason = "no recognised image format in the header"; return false; }

            if (Math.Max(info.Width, info.Height) <= maxEdge)
            {
                reason = $"already within the {maxEdge}px cap at {info.Width}x{info.Height}";
                return false;
            }
            var declaredPixels = (long)info.Width * info.Height;
            if (declaredPixels > MaxSourcePixels)
            {
                reason = $"declared canvas {info.Width}x{info.Height} ({declaredPixels:N0}px) exceeds the " +
                         $"{MaxSourcePixels:N0}px decode cap (decompression-bomb guard)";
                return false;
            }

            stream.Position = 0;
            using var image = Image.Load(FirstFrameOnly, stream);
            image.Mutate(x => x.Resize(new ResizeOptions { Mode = ResizeMode.Max, Size = new Size(maxEdge, maxEdge) }));
            // PNG, not JPEG: a lossy re-encode of a proxy that exists to be read by OCR would add
            // compression artifacts to the very glyph edges the consumer is trying to resolve.
            save(image);
            reason = $"{info.Width}x{info.Height} -> {image.Width}x{image.Height}";
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Corrupt, truncated, encrypted, or not an image behind an image extension — all of which
            // are ordinary shapes for seized media. The caller falls back to the original.
            reason = $"{ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }

    private static DecodeOutcome Decode(string path)
    {
        var opened = false;
        try
        {
            // Read-only open with the same share mode every other read-only open in this codebase uses
            // (see EncryptionFileTriage.TryReadHeader) — never blocks the target's own writers/deleters,
            // never opens for write, never mutates mtime/ctime.
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            opened = true;

            if (stream.Length == 0 || stream.Length > MaxSourceBytes)
                return new DecodeOutcome(null, null, 0, 0, opened,
                    $"{stream.Length:N0} bytes is outside the 0 < n <= {MaxSourceBytes / (1024 * 1024)}MB " +
                    "source-size window — not decoded, no thumbnail", "outside the source-size window", null);

            // Header-only sniff FIRST: format + declared (first-frame) dimensions without allocating
            // the full pixel buffer.
            var info = Image.Identify(FirstFrameOnly, stream, out var format);
            if (info is null)
                return new DecodeOutcome(null, null, 0, 0, opened, "no recognised image format in the header — no thumbnail", "not an image format", null);

            var exifFields = ExtractExifFields(info.Metadata.ExifProfile);

            var declaredPixels = (long)info.Width * info.Height;
            if (declaredPixels > MaxSourcePixels)
                return new DecodeOutcome(null, null, info.Width, info.Height, opened,
                    $"declared canvas {info.Width}x{info.Height} ({declaredPixels:N0}px) exceeds the " +
                    $"{MaxSourcePixels:N0}px decode cap (decompression-bomb guard) — not decoded, no thumbnail", "over the decode pixel cap", exifFields);

            stream.Position = 0;
            // FirstFrameOnly (see that field's doc comment): forces the GIF/TIFF decoders to materialize
            // exactly one frame regardless of how many the source declares — the fix for blocking finding
            // #1, not just a cap re-check.
            using var image = Image.Load(FirstFrameOnly, stream);

            // ResizeMode.Max preserves aspect ratio and fits inside the box; the guard stops a small image
            // being UPSCALED into a bigger base64 payload than the original.
            if (Math.Max(image.Width, image.Height) > MaxEdge)
                image.Mutate(x => x.Resize(new ResizeOptions { Mode = ResizeMode.Max, Size = new Size(MaxEdge, MaxEdge) }));

            // §6.1.3: JPEG, or PNG when the source carries alpha (a JPEG re-encode flattens transparency
            // to black). IImageInfo.PixelType.AlphaRepresentation is NOT usable for this — ImageSharp 2.x
            // leaves it null ("unknown") for every format including RGBA PNGs, verified — so alpha is
            // inferred from the detected format plus the header bit depth, both of which ARE reliable.
            // ponytail: GIF/WebP/TIFF are assumed alpha-capable rather than probed, so an opaque one gets a
            // slightly larger PNG thumbnail than it needs. Erring toward PNG only costs bytes; erring toward
            // JPEG would silently black out real transparency. Probe per-format if payload size ever bites.
            var hasAlpha = format?.DefaultMimeType switch
            {
                "image/png" => info.PixelType?.BitsPerPixel is 32 or 64, // RGBA/RGBA64; 24/48 = opaque RGB
                "image/gif" or "image/webp" or "image/tiff" => true,
                _ => false, // JPEG/BMP/PBM/TGA carry no alpha channel
            };

            using var mem = new MemoryStream();
            if (hasAlpha)
                image.SaveAsPng(mem);
            else
                image.SaveAsJpeg(mem);

            var detail = $"{info.Width}x{info.Height} -> {image.Width}x{image.Height} " +
                         $"{(hasAlpha ? "PNG" : "JPEG")} thumbnail rendered ({mem.Length:N0} bytes)";
            return new DecodeOutcome(mem.ToArray(), hasAlpha ? "image/png" : "image/jpeg", info.Width, info.Height, opened, detail, null, exifFields);
        }
        catch (Exception ex)
        {
            // Corrupt/truncated image, non-image content behind an image extension, an ENCRYPTED file
            // with an image extension (§0.1 — expected, not an error), an unreadable/locked file, or an
            // ImageSharp decoder refusing the bytes. All degrade to "no thumbnail on this fact"; the
            // other facts' thumbnails and the report itself are unaffected.
            return new DecodeOutcome(null, null, 0, 0, opened, $"not decodable as an image ({ex.GetType().Name}) — no thumbnail",
                opened ? "not decodable" : "could not be opened", null);
        }
    }

    private static IReadOnlyDictionary<string, string?>? ExtractExifFields(ExifProfile? profile)
    {
        if (profile is null)
            return null;

        var fields = new Dictionary<string, string?>();
        TryAddExifField(fields, ExifMakeField, profile, ExifTag.Make);
        TryAddExifField(fields, ExifModelField, profile, ExifTag.Model);
        TryAddExifField(fields, ExifOwnerNameField, profile, ExifTag.OwnerName);
        TryAddExifField(fields, ExifSerialNumberField, profile, ExifTag.SerialNumber);
        return fields.Count > 0 ? fields : null;
    }

    private static void TryAddExifField(Dictionary<string, string?> fields, string key, ExifProfile profile, ExifTag<string> tag)
    {
        try
        {
            var value = profile.GetValue(tag);
            if (value?.Value is not { } raw)
                return;
            var cleaned = Sanitize(raw).Trim();
            if (cleaned.Length == 0)
                return;
            if (cleaned.Length > MaxExifFieldLength)
                cleaned = cleaned[..MaxExifFieldLength];
            fields[key] = cleaned;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }
    }

    /// <summary>Target-controlled paths reach the footprint log verbatim otherwise — strip control
    /// characters AND Unicode bidi-override/zero-width formatting characters (security-audit gate, low
    /// finding #6: <c>U+202E</c> RLO and friends are not <see cref="char.IsControl"/> but can make a
    /// filename DISPLAY as something other than what it is in the report's footprint view — a
    /// court-defensibility concern, not just a terminal-escape one) so a crafted filename cannot inject
    /// line breaks/escapes/spoofed rendering into the disclosure record.</summary>
    private static string Sanitize(string s) => SuspectText.Clean(s)!;
}
