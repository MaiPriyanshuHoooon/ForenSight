using System.Collections.Concurrent;
using System.Globalization;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile;

/// <summary>
/// Phone Documents: the text of files a person saved on a phone (iPhone Files app and app Documents folders, Android Download and Documents),
/// shared by the iPhone and Android modules. The module lists candidates and supplies a lazy copy to scratch; this reads them with the laptop's ContentExtraction.
/// </summary>
internal static class PhoneDocuments
{
    public const string SubArtifact = "Phone Documents";

    /// <summary>Live Triage caps (Gateway Review 30 §4.1); Lab Mode has the 200 MB per-file cap of ContentExtraction only.</summary>
    internal const long LivePerFileBytes = 50L * 1024 * 1024, LiveTotalBytes = 1024L * 1024 * 1024;
    internal const int LiveMaxFiles = 2000;
    private const long SniffMaxBytes = 1024 * 1024;

    /// <summary>One file the phone holds; <see cref="Copy"/> brings it to a scratch file on this computer (null when it cannot).</summary>
    internal sealed record Candidate(string FileName, string Path, string Location, string? BackupFile, long? Size, string? ModifiedUtc, string? CreatedUtc,
        string Source, bool AppFolder, Func<CancellationToken, Task<string?>> Copy);

    /// <summary>The per-file wall-clock deadline, replaceable by a test.</summary>
    internal static TimeSpan PerFileDeadline { get; set; } = TimeSpan.FromSeconds(120);

    private static readonly HashSet<string> Markers = new(StringComparer.OrdinalIgnoreCase) { ".nomedia", ".DS_Store" };
    private static readonly HashSet<string> Media = new(StringComparer.OrdinalIgnoreCase)
    {
        ".mp3", ".m4a", ".aac", ".wav", ".flac", ".ogg", ".opus", ".mp4", ".m4v", ".mov", ".mkv", ".avi", ".3gp", ".webm", ".heic", ".heif", ".gif",
    };
    private static readonly HashSet<string> Pictures = new(StringComparer.OrdinalIgnoreCase) { ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff" };
    private static readonly HashSet<string> AppMachinery = new(StringComparer.OrdinalIgnoreCase) { ".json", ".xml", ".plist", ".log", ".db", ".sqlite", ".ini", ".cfg", ".conf" };

    /// <summary>Names the phone supplies are evidence, not paths: refused when they hold control characters or a dot-dot segment.</summary>
    internal static bool IsSafePhonePath(string? path) =>
        path is { Length: > 0 } && !path.Any(char.IsControl) && !path.Replace('\\', '/').Split('/').Contains("..");

    /// <summary>Whether OCR is on for this run (Lab turns it on, Live needs --ocr-screenshots, --no-ocr wins).</summary>
    internal static bool OcrOn(CollectionContext context) => ScreenshotOcr.WhyOff(context) is null;

    internal sealed record Outcome(List<Fact> Rows, string Line);

    private sealed class Tally
    {
        public long Zero, Markers, Media, Pictures, Machinery, NotDocument, Unsafe, Live, Copied, Failed, Read, Copies, NotRead, OcrPicturesNoText;
    }

    /// <summary>Runs the step over the candidates a module listed; never throws except on cancellation. Copies stay in scratch (registered in <see cref="PhoneCopyLedger"/>) until the retention step.</summary>
    public static async Task<Outcome> RunAsync(string moduleId, string label, CollectionContext context, IReadOnlyList<Candidate> candidates,
        string listedNote, CancellationToken ct)
    {
        var t = new Tally();
        var ocr = OcrOn(context);
        var rows = new ConcurrentBag<Fact>();
        var toRead = new List<Candidate>();
        var metadataOnly = new List<(Candidate C, string Why)>();
        foreach (var c in candidates)
        {
            var ext = System.IO.Path.GetExtension(c.FileName);
            if (!IsSafePhonePath(c.Path)) { t.Unsafe++; continue; }
            if (c.Size == 0) { t.Zero++; continue; }
            if (Markers.Contains(c.FileName) || Markers.Contains(ext) || c.FileName.StartsWith("._", StringComparison.Ordinal)) { t.Markers++; continue; }
            if (Media.Contains(ext)) { t.Media++; continue; }
            if (Pictures.Contains(ext)) { if (ocr && !c.AppFolder) toRead.Add(c); else t.Pictures++; continue; }
            if (c.AppFolder)
            {
                if (AppMachinery.Contains(ext)) { t.Machinery++; continue; }
                if (!ContentExtraction.IsSupported(c.FileName)) { t.NotDocument++; continue; }
            }
            toRead.Add(c);
        }
        // Live caps: newest first, then metadata-only rows past the cap.
        var ordered = toRead.OrderByDescending(c => c.ModifiedUtc ?? "").ThenBy(c => c.Path, StringComparer.Ordinal).ToList();
        if (!context.LabMode)
        {
            long total = 0; var kept = new List<Candidate>();
            foreach (var c in ordered)
            {
                var size = c.Size ?? 0;
                if (size > LivePerFileBytes) { metadataOnly.Add((c, "not read: Live cap of 50 MB per file")); t.Live++; }
                else if (kept.Count >= LiveMaxFiles || total + size > LiveTotalBytes) { metadataOnly.Add((c, "not read: Live cap of 1 GB or 2,000 files reached")); t.Live++; }
                else { kept.Add(c); total += size; }
            }
            ordered = kept;
        }
        var scratch = context.NewScratchPath("phone-documents");
        Directory.CreateDirectory(scratch);
        var copyWorkers = Math.Max(1, context.CapWorkers(Math.Min(Math.Max(ordered.Count, 1), 2)));
        var copied = new ConcurrentBag<(Candidate C, string Local, string? Sha, string? Format)>();
        await Parallel.ForEachAsync(ordered, new ParallelOptions { MaxDegreeOfParallelism = copyWorkers, CancellationToken = ct }, async (c, token) =>
        {
            if (ContentExtraction.FormatFor(c.FileName) is null && c.Size is > SniffMaxBytes)
            {
                lock (metadataOnly) metadataOnly.Add((c, $"format not read for text ({(System.IO.Path.GetExtension(c.FileName) is { Length: > 0 } x ? x : "no extension")}, over 1 MB)"));
                return;
            }
            string? local;
            try { local = await c.Copy(token); }
            catch (Exception ex) when (ex is not OperationCanceledException || !token.IsCancellationRequested) { local = null; }
            if (local is null || !File.Exists(local)) { Interlocked.Increment(ref t.Failed); lock (metadataOnly) metadataOnly.Add((c, "not read: the file could not be copied from the phone")); return; }
            var format = ContentExtraction.FormatFor(c.FileName);
            if (format is null)
            {
                // Q6: a small file with an unknown extension is read as text only when it is text.
                if (IsSmallText(local) && (c.Size ?? new FileInfo(local).Length) <= SniffMaxBytes)
                {
                    var renamed = local + ".txt";
                    File.Move(local, renamed);
                    local = renamed; format = "text";
                }
                else { lock (metadataOnly) metadataOnly.Add((c, $"format not read for text ({(System.IO.Path.GetExtension(c.FileName) is { Length: > 0 } e ? e : "no extension")})")); TryDelete(local); return; }
            }
            var sha = await ContentIdentity.For(context).Sha256Async(local, token);
            copied.Add((c, local, sha, format));
        });
        // One read per content: the first copy of a SHA-256 is read, the rest become copy rows.
        var leaders = new Dictionary<string, Candidate>(StringComparer.Ordinal);
        var work = new List<(Candidate C, string Local, string? Sha)>();
        var copyRows = new List<(Candidate C, string Sha, Candidate Leader)>();
        foreach (var x in copied.OrderBy(x => x.C.Path, StringComparer.Ordinal))
        {
            if (x.Sha is not null && leaders.TryGetValue(x.Sha, out var leader)) { copyRows.Add((x.C, x.Sha, leader)); TryDelete(x.Local); continue; }
            if (x.Sha is not null) leaders[x.Sha] = x.C;
            work.Add((x.C, x.Local, x.Sha));
        }
        var workers = Math.Max(1, context.CapWorkers(Math.Min(Math.Max(work.Count, 1), Environment.ProcessorCount)));
        var leaderRows = new ConcurrentDictionary<string, Fact>(StringComparer.Ordinal);
        var leaderNotRead = new ConcurrentDictionary<string, string>(StringComparer.Ordinal); // a copy row says why its leader was not read
        await Parallel.ForEachAsync(work, new ParallelOptions { MaxDegreeOfParallelism = workers, CancellationToken = ct }, async (w, token) =>
        {
            IReadOnlyList<Fact> facts;
            try
            {
                using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
                var task = ContentExtraction.ExtractAsync(moduleId, w.Local, context, scratch, 0, null, budget.Token);
                facts = await task.WaitAsync(PerFileDeadline, token);
            }
            catch (TimeoutException) { facts = new[] { ContentExtraction.TimeoutDegradedFact(moduleId, w.Local, PerFileDeadline) }; }
            catch (Exception ex) when (ex is not OperationCanceledException || !token.IsCancellationRequested) { facts = Array.Empty<Fact>(); }
            var main = facts.FirstOrDefault(f => f.Fields.GetValueOrDefault("path") == w.Local);
            var isPicture = Pictures.Contains(System.IO.Path.GetExtension(w.C.FileName));
            if (main is null || (isPicture && string.IsNullOrWhiteSpace(main.Fields.GetValueOrDefault("text_content"))))
            {
                if (isPicture) { Interlocked.Increment(ref t.OcrPicturesNoText); Interlocked.Increment(ref t.Pictures); TryDelete(w.Local); if (w.Sha is not null) leaderNotRead[w.Sha] = "not read: OCR found no text in the first copy of this content"; }
                else { Interlocked.Increment(ref t.Failed); lock (metadataOnly) metadataOnly.Add((w.C, "not read: the extractor returned nothing")); if (w.Sha is not null) leaderNotRead[w.Sha] = "not read: the extractor returned nothing for the first copy of this content"; }
                return;
            }
            Interlocked.Increment(ref t.Read);
            if (w.Sha is not null) PhoneCopyLedger.Register(w.Sha, w.Local, PhoneCopyLedger.DocumentsFolder, w.C.FileName);
            var row = Build(moduleId, w.C, main, w.Sha);
            rows.Add(row);
            if (w.Sha is not null) leaderRows[w.Sha] = row;
            // an e-mail's attachments are their own rows, named by the phone's path of the e-mail
            foreach (var att in facts.Where(f => f.Fields.GetValueOrDefault("container_path") == w.Local))
                rows.Add(Build(moduleId, w.C with { FileName = System.IO.Path.GetFileName(att.Fields.GetValueOrDefault("path") ?? "attachment"), Path = w.C.Path + " > " + System.IO.Path.GetFileName(att.Fields.GetValueOrDefault("path") ?? "attachment"), Size = null }, att, null, w.C.Path));
        });
        foreach (var (c, sha, leader) in copyRows)
        {
            t.Copies++;
            var fields = Common(c, sha);
            fields["format"] = ContentExtraction.FormatFor(c.FileName) ?? "text";
            fields["same_content_as"] = leader.Path;
            fields["extraction_method"] = ContentExtraction.CopyExtractionMethod;
            if (leaderNotRead.TryGetValue(sha, out var why)) fields["not_read_reason"] = why;
            if (leaderRows.TryGetValue(sha, out var lr))
                foreach (var k in new[] { "extraction_error", "content_class", "content_class_reason" })
                    if (lr.Fields.GetValueOrDefault(k) is { Length: > 0 } v && !(k == "extraction_error" && ContentExtraction.IsTransientError(v))) fields[k] = v;
            rows.Add(PhoneFacts.Make(moduleId, SubArtifact, fields));
        }
        foreach (var (c, why) in metadataOnly)
        {
            t.NotRead++;
            var fields = Common(c, null);
            fields["format"] = ContentExtraction.FormatFor(c.FileName);
            fields["not_read_reason"] = why;
            rows.Add(PhoneFacts.Make(moduleId, SubArtifact, fields));
        }
        try { Directory.Delete(scratch, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* the run's scratch purge removes it */ }
        var ordered2 = rows.OrderByDescending(f => f.Fields.GetValueOrDefault("modified_utc") ?? "").ThenBy(f => f.Fields.GetValueOrDefault("path"), StringComparer.Ordinal).ToList();
        var line = $"{label}: Phone Documents — {listedNote}; {t.Read:N0} read for text, {t.Copies:N0} byte-identical copies of an earlier file (not read again), {t.NotRead:N0} not read ({t.Live:N0} over the Live cap, {t.Failed:N0} could not be copied or read, the rest in a format not read for text). " +
            $"Dropped by rule: {t.Zero:N0} empty files, {t.Markers:N0} marker files (.nomedia, .DS_Store, AppleDouble), {t.Media:N0} audio or video files, {t.Pictures:N0} pictures ({(ocr ? "OCR found no text in " + t.OcrPicturesNoText.ToString("N0") + " and the rest are app pictures" : "OCR is off, and pictures are rows of Photos or Media")}), " +
            $"{t.Machinery:N0} app state files and {t.NotDocument:N0} non-document files in app folders, {t.Unsafe:N0} with an unsafe name. " +
            "Files were read from copies in this run's scratch folder, each hashed once with SHA-256; the analyzers then decide which copies are kept as evidence (see the retention line).";
        return new Outcome(ordered2, line);
    }

    private static Dictionary<string, string?> Common(Candidate c, string? sha) => new()
    {
        ["file_name"] = c.FileName,
        ["path"] = c.Path,
        ["location"] = c.Location,
        ["backup_file"] = c.BackupFile,
        ["size_bytes"] = c.Size?.ToString(CultureInfo.InvariantCulture),
        ["modified_utc"] = c.ModifiedUtc,
        ["created_utc"] = c.CreatedUtc,
        ["sha256"] = sha,
        ["source_doc_sha256"] = sha,
        ["source"] = c.Source,
        ["sensitive"] = "true",
    };

    private static Fact Build(string moduleId, Candidate c, Fact extracted, string? sha, string? containerPhonePath = null)
    {
        var f = Common(c, sha ?? extracted.Fields.GetValueOrDefault("sha256"));
        foreach (var k in new[] { "format", "text_content", "extraction_method", "page_count", "truncated", "extraction_error", "content_class", "content_class_reason", "ocr_confidence", "hex_preview", "probabilistic_transcription", "heuristic_extraction" })
            f[k] = extracted.Fields.GetValueOrDefault(k);
        if (containerPhonePath is not null) f["container_path"] = containerPhonePath;
        return PhoneFacts.Make(moduleId, SubArtifact, f);
    }

    private static bool IsSmallText(string local)
    {
        try
        {
            var buf = new byte[(int)Math.Min(SniffMaxBytes, new FileInfo(local).Length)];
            using (var s = ReadOnlyOpen.Open(local)) { var n = s.Read(buf, 0, buf.Length); Array.Resize(ref buf, n); }
            if (buf.Contains((byte)0)) return false;
            return ContentSanitizer.Classify(System.Text.Encoding.UTF8.GetString(buf), out _) == ContentClass.Text;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* scratch is purged at the end of the run */ }
    }
}
