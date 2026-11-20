using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using UglyToad.PdfPig;
using UglyToad.PdfPig.Content;

namespace ForenSight.Modules.Common;

/// <summary>
/// Gateway #16 §A.1 Option A (docs/gateways/critical-hits-thumbnails.md): previews the PDF page a hit sits on.
/// PdfPig (in-process, managed, Apache-2.0) finds the page and the matched letters' boxes; the page itself is
/// rasterised by ForenSight's own NativeAOT <c>pdf-render</c> helper over pdfium (BSD-3/Apache-2), spawned as a
/// SEPARATE PROCESS with an argument array (Gateway #9 process isolation: pdfium never loads in-process).
///
/// Trust, exactly as AVML/ForenRam: the helper and its pdfium library are copied from the sidecar into an
/// off-target work folder beside <c>thumbs/</c>, the COPIES are hashed, and both digests must match the
/// Ed25519-signed acquirer manifest (<see cref="Licensing.AcquirerManifest.VerifyDigest"/>) before anything
/// executes. There is no bypass: an absent or unpinned helper means every PDF hit keeps its snippet card,
/// disclosed. The work folder is purged before returning. Never throws; one bad PDF loses only its own preview.
/// </summary>
public static class PdfPageRender
{
    /// <summary>Sidecar folder: <c>pdf-render/&lt;os&gt;-&lt;arch&gt;/</c>, the same slot names as <c>ocr/</c>.</summary>
    internal const string SidecarFolder = "pdf-render";

    internal static string HelperFile => OperatingSystem.IsWindows() ? "pdf-render.exe" : "pdf-render";
    internal static string LibraryFile => OperatingSystem.IsWindows() ? "pdfium.dll" : OperatingSystem.IsMacOS() ? "libpdfium.dylib" : "libpdfium.so";

    private const int MaxEdge = 640;                          // same longest edge as image previews
    private const long MaxPdfBytes = 256L * 1024 * 1024;      // the helper enforces the same cap
    internal static TimeSpan LocateDeadline = TimeSpan.FromSeconds(10);   // test seam, like ThumbnailStage.RenderDeadline
    internal static TimeSpan RenderTimeout = TimeSpan.FromSeconds(15);

    private static readonly Func<string, string, (bool Allowed, string Detail)> DefaultVerifier =
        (name, sha256) => Licensing.AcquirerManifest.VerifyDigest(name, sha256);

    /// <summary>The <see cref="PdfPageRenderDelegate"/> the CLI and GUI inject. Production always verifies against the embedded signed manifest.</summary>
    public static IReadOnlyList<PdfRenderResult> Render(IReadOnlyList<PdfRenderRequest> requests, string thumbsDir, string sidecarBaseDirectory,
        FootprintLog footprint, int workers, CancellationToken cancellationToken) =>
        Render(requests, thumbsDir, sidecarBaseDirectory, footprint, workers, cancellationToken, null);

    /// <summary>Test seam: <paramref name="integrityVerifier"/> replaces the manifest check (same shape as MemoryAcquirerRunner's).</summary>
    internal static IReadOnlyList<PdfRenderResult> Render(IReadOnlyList<PdfRenderRequest> requests, string thumbsDir, string sidecarBaseDirectory,
        FootprintLog footprint, int workers, CancellationToken ct, Func<string, string, (bool Allowed, string Detail)>? integrityVerifier)
    {
        var results = new PdfRenderResult[requests.Count];
        PdfRenderResult[] All(string reason) { Array.Fill(results, new PdfRenderResult(null, 0, 0, null, reason)); return results; }
        if (requests.Count == 0)
            return results;

        var slot = OcrSidecarRunner.PlatformSidecarDirectories().FirstOrDefault(d =>
            File.Exists(Path.Combine(sidecarBaseDirectory, SidecarFolder, d, HelperFile)) && File.Exists(Path.Combine(sidecarBaseDirectory, SidecarFolder, d, LibraryFile)));
        if (slot is null)
        {
            footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId,
                $"PDF page pictures were not made because the helper is missing. PDF page render: helper not provisioned, no '{SidecarFolder}/{OcrSidecarRunner.PlatformSidecarDirectories()[0]}/{HelperFile}' + '{LibraryFile}' " +
                $"on the sidecar. {requests.Count:N0} PDF file/value pair{(requests.Count == 1 ? "" : "s")} keep the text-snippet card. Nothing was copied or executed.");
            return All("PDF render helper not provisioned on the sidecar");
        }

        var outputDir = Path.GetDirectoryName(Path.GetFullPath(thumbsDir))!;
        var (work, usedTmpfs) = MemoryAcquirerRunner.ChooseWorkDir(outputDir, "forensight-pdf-render-");
        try
        {
            Directory.CreateDirectory(work);
            var verifier = integrityVerifier ?? DefaultVerifier;
            var refused = new List<string>();
            foreach (var file in new[] { HelperFile, LibraryFile })
            {
                // Copy, then hash the COPY that will actually run, so a sidecar file swapped after the check is never the one executed.
                var copy = Path.Combine(work, file);
                using (var src = new FileStream(Path.Combine(sidecarBaseDirectory, SidecarFolder, slot, file), FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var dst = new FileStream(copy, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    src.CopyTo(dst);
                string sha;
                using (var fs = new FileStream(copy, FileMode.Open, FileAccess.Read, FileShare.Read))
                    sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                var name = $"{SidecarFolder}/{slot}/{file}";
                var (allowed, detail) = verifier(name, sha);
                footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId,
                    $"PDF page render: copied '{name}' sha256={sha} to '{work}' ({(usedTmpfs ? "RAM-backed tmpfs — the output media rejects exec" : "off-target work folder beside thumbs/")}; purged after the pass). Manifest check: {detail}");
                if (!allowed)
                    refused.Add(name);
            }
            if (refused.Count > 0)
            {
                footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId,
                    $"PDF page pictures were not made because the helper failed its integrity check. PDF page render refused: {string.Join(", ", refused)} not cleared by the Ed25519-signed acquirer manifest. The helper was not " +
                    $"executed; {requests.Count:N0} PDF file/value pair{(requests.Count == 1 ? "" : "s")} keep the text-snippet card.");
                return All(ThumbnailStage.PdfHelperUntrusted);
            }
            var helper = Path.Combine(work, HelperFile);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(helper, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var byPath = Enumerable.Range(0, requests.Count).GroupBy(i => requests[i].PdfPath, StringComparer.Ordinal).ToArray();
            var lines = new string?[byPath.Length];
            var spawned = new int[1];   // helper processes actually started this pass
            // Async all the way down (blocking here starved the pool: 53 s, false timeouts). Half the workers: each drives a PdfPig parse AND a helper process (measured best on 4P+4E).
            Parallel.ForEachAsync(Enumerable.Range(0, byPath.Length), new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, workers / 2), CancellationToken = ct },
                async (g, token) => lines[g] = await RenderFileAsync(byPath[g].Key, byPath[g].ToArray(), requests, results, helper, work, thumbsDir, footprint, spawned, token)).GetAwaiter().GetResult();
            foreach (var line in lines)
                if (line is not null)
                    footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId, line);
            if (spawned[0] > 0)
                footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId, ExecutionTraces(helper, spawned[0]));
            for (var i = 0; i < results.Length; i++)
                results[i] ??= new PdfRenderResult(null, 0, 0, null, "not rendered");
            return results;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId, $"PDF page pictures were not made because the helper could not be set up in '{work}' ({ex.GetType().Name}). Nothing was executed.");
            return All("PDF render helper could not be staged");
        }
        finally
        {
            try { if (Directory.Exists(work)) Directory.Delete(work, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId,
                Directory.Exists(work) ? $"PDF page render: work folder '{work}' could not be purged — remove it by hand." : $"PDF page render: work folder '{work}' purged.");
        }
    }

    /// <summary>The OS records that running the helper leaves on the HOST, named with the exact executed path (mirrors RamAcquisitionModule's trace disclosure).</summary>
    internal static string ExecutionTraces(string helper, int runs)
    {
        var head = $"PDF page render: the helper was executed {runs:N0} time{(runs == 1 ? "" : "s")} from '{helper}'. Unavoidable traces of running any executable, disclosed rather than pretended away: ";
        if (OperatingSystem.IsWindows())
            return head + $"(1) a Prefetch entry C:\\Windows\\Prefetch\\PDF-RENDER.EXE-<path hash>.pf naming '{helper}' (where Prefetch is enabled); " +
                   $"(2) an Amcache.hve InventoryApplicationFile entry and (3) a Shimcache (AppCompatCache) entry for '{helper}', the latter written to the SYSTEM hive at shutdown; " +
                   "(4) a BAM/DAM last-execution value under HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\<SID> for the same path. " +
                   "The work folder is purged, but these records of the execution remain on the host and an examiner will find them.";
        if (OperatingSystem.IsMacOS())
            return head + "the helper is ad-hoc signed, so syspolicyd/XProtect may assess the first execution and record it (the ExecPolicy database " +
                   "/var/db/SystemPolicyConfiguration/ExecPolicy, unified-log entries from syspolicyd/amfid), and the process exec is visible to the unified log " +
                   "and to any installed EDR. The work folder is purged; these records remain on the host.";
        return head + "a process exec visible to auditd (where an execve rule is loaded) and to any installed EDR. The work folder is purged; such records remain on the host.";
    }

    /// <summary>Where one request's match is: the 0-based page, its preview pixel size, and the region (null when unknown), or why not.</summary>
    internal readonly record struct Located(int Page, int Width, int Height, string? Region, string? Fail);

    // One PDF: locate every request's page in one PdfPig pass, render each distinct page once, stamp results. Returns the footprint line.
    private static async Task<string?> RenderFileAsync(string path, int[] indexes, IReadOnlyList<PdfRenderRequest> requests, PdfRenderResult[] results,
        string helper, string work, string thumbsDir, FootprintLog footprint, int[] spawned, CancellationToken ct)
    {
        void FailAll(string reason) { foreach (var i in indexes) results[i] = new PdfRenderResult(null, 0, 0, null, reason); }
        if (!File.Exists(path)) { FailAll("file not present at render time"); return null; }

        // PdfPig observes no cancellation: a hostile PDF that hangs it is abandoned at the deadline, like ThumbnailStage's decode watchdog.
        var task = Task.Factory.StartNew(() => Locate(path, indexes.Select(i => requests[i]).ToArray()), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        Located[] located;
        try
        {
            located = await task.WaitAsync(LocateDeadline, ct);
        }
        catch (TimeoutException)
        {
            _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
            FailAll("PDF text search over the per-file time budget");
            return $"PDF hit preview: opened '{Clean(path)}' READ-ONLY for a text-layer search; it exceeded the {LocateDeadline.TotalSeconds:0}s budget and was abandoned — no preview.";
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            FailAll("not a readable PDF");
            return $"PDF hit preview: opened '{Clean(path)}' READ-ONLY; PdfPig could not parse it ({ex.GetType().Name}) — no preview.";
        }

        var pages = new Dictionary<int, (string? File, string? Fail)>();
        for (var k = 0; k < indexes.Length; k++)
        {
            var at = located[k];
            if (at.Fail is not null) { results[indexes[k]] = new PdfRenderResult(null, 0, 0, null, at.Fail); continue; }
            if (!pages.TryGetValue(at.Page, out var page))
                pages[at.Page] = page = await RenderPageAsync(path, at, helper, work, thumbsDir, footprint, spawned, ct);
            results[indexes[k]] = page.File is null
                ? new PdfRenderResult(null, 0, 0, null, page.Fail)
                : new PdfRenderResult(page.File, at.Width, at.Height, at.Region, null);
        }
        var ok = pages.Where(p => p.Value.File is not null).Select(p => (p.Key + 1).ToString(CultureInfo.InvariantCulture)).ToArray();
        var bad = pages.Where(p => p.Value.File is null).Select(p => $"page {p.Key + 1}: {p.Value.Fail}").ToArray();
        return $"PDF hit preview: opened '{Clean(path)}' READ-ONLY for a PdfPig text-layer search (in-process; may update last-access time per " +
               "OS/mount policy, mtime/ctime unchanged)" +
               (pages.Count == 0 ? " — no page located, no render" : $"; the signed pdf-render helper re-read it read-only in a separate process to render page(s) " +
               $"{(ok.Length == 0 ? "none" : string.Join(",", ok))} into '{ThumbnailStage.ThumbsFolder}/'" + (bad.Length == 0 ? "" : $" ({string.Join("; ", bad)})")) + ".";
    }

    // Spawns the verified helper for one page (argument array, CWD and TMP pinned to the work folder), then encodes its raw RGB to thumbs/.
    private static async Task<(string? File, string? Fail)> RenderPageAsync(string path, Located at, string helper, string work, string thumbsDir, FootprintLog footprint, int[] spawned, CancellationToken ct)
    {
        var raw = Path.Combine(work, Guid.NewGuid().ToString("N") + ".rgb");
        try
        {
            var inv = CultureInfo.InvariantCulture;
            Interlocked.Increment(ref spawned[0]);
            var (exit, _, stderr) = await ProcessRunner.RunAsync(helper,
                new[] { path, at.Page.ToString(inv), at.Width.ToString(inv), at.Height.ToString(inv), raw },
                ThumbnailStage.ModuleId, "PDF page render", footprint, ct, RenderTimeout, workingDirectory: work, tempDirectory: work);
            if (exit != 0)
            {
                var err = Clean(stderr.Trim());
                return (null, $"pdf-render exited {exit}" + (err.Length == 0 ? "" : $" ({err[..Math.Min(80, err.Length)]})"));
            }
            var bytes = await File.ReadAllBytesAsync(raw, ct);
            if (bytes.Length != at.Width * at.Height * 3)
                return (null, "pdf-render returned a wrong-sized page");
            var name = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(path + "\n#page=" + at.Page.ToString(inv))))[..20].ToLowerInvariant() + ".jpg";
            Directory.CreateDirectory(thumbsDir);
            using (var img = Image.LoadPixelData<Rgb24>(bytes, at.Width, at.Height))
                img.SaveAsJpeg(Path.Combine(thumbsDir, name));
            return (ThumbnailStage.ThumbsFolder + "/" + name, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            return (null, ex is TimeoutException ? "pdf-render over its time budget" : $"page render failed ({ex.GetType().Name})");
        }
        finally
        {
            try { File.Delete(raw); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    // PdfPig pass: per request, the page whose text layer holds the snippet (then the value), and the matched letters' boxes in preview pixels.
    internal static Located[] Locate(string path, IReadOnlyList<PdfRenderRequest> reqs)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (fs.Length is 0 or > MaxPdfBytes)
            return reqs.Select(_ => new Located(0, 0, 0, null, "outside the PDF size window")).ToArray();
        using var doc = PdfDocument.Open(fs);
        var count = doc.NumberOfPages;
        var cache = new (string Text, int[] Map, IReadOnlyList<Letter> Letters)?[count];
        (string Text, int[] Map, IReadOnlyList<Letter> Letters) TextOf(int p) => cache[p] ??= Flatten(doc.GetPage(p + 1).Letters);

        var located = new Located[reqs.Count];
        for (var r = 0; r < reqs.Count; r++)
        {
            var needle = Strip(reqs[r].MatchedValue);
            var core = Strip(reqs[r].Snippet?.Replace("…", " "));
            int page = -1, start = -1;
            // The analyzer's own page first; the search below is only the fallback when it is unknown or the text layer disagrees.
            if (needle.Length > 0 && reqs[r].FirstPage >= 1 && reqs[r].FirstPage <= count
                && TextOf(reqs[r].FirstPage - 1).Text.IndexOf(needle, StringComparison.OrdinalIgnoreCase) is var fi and >= 0)
                (page, start) = (reqs[r].FirstPage - 1, fi);
            else if (needle.Length > 0)
            {
                // One pass: stop at the page where the value sits inside the hit's own snippet; else keep the first page carrying the value.
                for (var p = 0; p < count; p++)
                {
                    var t = TextOf(p).Text;
                    var ni = t.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
                    if (ni < 0) continue;
                    if (page < 0) (page, start) = (p, ni);
                    var si = core.Length == 0 ? -1 : t.IndexOf(core, StringComparison.OrdinalIgnoreCase);
                    var inSnippet = si < 0 ? -1 : t.IndexOf(needle, si, StringComparison.OrdinalIgnoreCase);
                    if (inSnippet >= 0 && inSnippet < si + core.Length) { (page, start) = (p, inSnippet); break; }
                    if (core.Length == 0) break;
                }
            }
            if (page < 0 && count != 1)
            {
                located[r] = new Located(0, 0, 0, null, "match not on a PDF text layer (scanned or OCR'd page)");
                continue;
            }
            page = Math.Max(page, 0); // a one-page PDF (e.g. a scan) still previews, just without a box

            var pdfPage = doc.GetPage(page + 1);
            var crop = pdfPage.CropBox.Bounds;
            var rotation = ((pdfPage.Rotation.Value % 360) + 360) % 360;
            double w = crop.Width, h = crop.Height;
            if (rotation is 90 or 270) (w, h) = (h, w);
            if (w <= 0 || h <= 0) { located[r] = new Located(0, 0, 0, null, "page has no size"); continue; }
            var scale = MaxEdge / Math.Max(w, h);
            var pxW = Math.Max(1, (int)Math.Round(w * scale));
            var pxH = Math.Max(1, (int)Math.Round(h * scale));
            // ponytail: boxes only on unrotated pages; a rotated page previews without a box until the transform is worth writing.
            var region = start >= 0 && rotation == 0 ? Boxes(TextOf(page), start, needle.Length, crop, scale, pxW, pxH) : null;
            located[r] = new Located(page, pxW, pxH, region, null);
        }
        return located;
    }

    // Page text with whitespace removed, plus which letter each character came from (a letter may carry several chars, e.g. a ligature).
    private static (string Text, int[] Map, IReadOnlyList<Letter> Letters) Flatten(IReadOnlyList<Letter> letters)
    {
        var sb = new StringBuilder();
        var map = new List<int>();
        for (var i = 0; i < letters.Count; i++)
            foreach (var c in letters[i].Value ?? "")
                if (!char.IsWhiteSpace(c)) { sb.Append(c); map.Add(i); }
        return (sb.ToString(), map.ToArray(), letters);
    }

    internal static string Strip(string? s) => s is null ? "" : string.Concat(s.Where(c => !char.IsWhiteSpace(c)));

    // Matched letters merged into one box per text line, as "x,y,w,h;…" in preview pixels (top-left origin).
    private static string? Boxes((string Text, int[] Map, IReadOnlyList<Letter> Letters) page, int start, int length,
        UglyToad.PdfPig.Core.PdfRectangle crop, double scale, int pxW, int pxH)
    {
        var lines = new List<(double L, double B, double R, double T)>();
        foreach (var li in page.Map.Skip(start).Take(length).Distinct())
        {
            var g = page.Letters[li].BoundingBox;
            double l = Math.Min(g.Left, g.Right), r = Math.Max(g.Left, g.Right), b = Math.Min(g.Bottom, g.Top), t = Math.Max(g.Bottom, g.Top);
            if (t - b < 0.5) t = b + Math.Max(page.Letters[li].PointSize, 1); // some fonts report a flat glyph box
            if (lines.Count > 0 && Math.Abs(lines[^1].B - b) <= 0.5 * Math.Max(lines[^1].T - lines[^1].B, t - b))
                lines[^1] = (Math.Min(lines[^1].L, l), Math.Min(lines[^1].B, b), Math.Max(lines[^1].R, r), Math.Max(lines[^1].T, t));
            else
                lines.Add((l, b, r, t));
        }
        if (lines.Count == 0)
            return null;
        var px = new List<(int X0, int Y0, int X1, int Y1)>();
        foreach (var x in lines)
        {
            var r = (X0: Math.Clamp((int)Math.Floor((x.L - crop.Left) * scale) - 2, 0, pxW), Y0: Math.Clamp((int)Math.Floor((crop.Top - x.T) * scale) - 2, 0, pxH),
                     X1: Math.Clamp((int)Math.Ceiling((x.R - crop.Left) * scale) + 2, 0, pxW), Y1: Math.Clamp((int)Math.Ceiling((crop.Top - x.B) * scale) + 2, 0, pxH));
            // Touching consecutive boxes become one (a vertical watermark otherwise yields a box per glyph).
            if (px.Count > 0 && r.X0 <= px[^1].X1 && px[^1].X0 <= r.X1 && r.Y0 <= px[^1].Y1 && px[^1].Y0 <= r.Y1)
                px[^1] = (Math.Min(px[^1].X0, r.X0), Math.Min(px[^1].Y0, r.Y0), Math.Max(px[^1].X1, r.X1), Math.Max(px[^1].Y1, r.Y1));
            else
                px.Add(r);
        }
        var inv = CultureInfo.InvariantCulture;
        return string.Join(";", px.Select(r => string.Create(inv, $"{r.X0},{r.Y0},{Math.Max(1, r.X1 - r.X0)},{Math.Max(1, r.Y1 - r.Y0)}")));
    }

    private static string Clean(string s) => SuspectText.Clean(s)!;
}
