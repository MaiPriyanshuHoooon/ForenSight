using SixLabors.ImageSharp;
using SixLabors.ImageSharp.Formats.Gif;
using SixLabors.ImageSharp.Formats.Tiff;
using SixLabors.ImageSharp.Metadata;
using SixLabors.ImageSharp.Metadata.Profiles.Exif;
using SixLabors.ImageSharp.Processing;

namespace ForenSight.Core;

/// <summary>
/// Gateway #16 (docs/gateways/critical-hits-thumbnails.md §5 Option B, §6.1 LOCKED) — the
/// post-analyzer, pre-write thumbnail pass. NOT a collector and NOT an analyzer: it runs once in
/// <see cref="ScanRunner"/> after every analyzer has finished (so <see cref="Fact.Severity"/> is
/// final) and before facts.json/report.html are serialized, and it scores nothing — it only attaches
/// a rendered preview to facts an analyzer ALREADY flagged.
///
/// Qualifying subset (§0.1, deliberately narrow): <see cref="Severity.High"/> /
/// <see cref="Severity.CriticalFde"/> / <see cref="Severity.CriticalIoc"/> AND a <c>path</c> field
/// pointing at a file that exists. Volume/process/socket-level Critical facts carry no <c>path</c>
/// and are never touched — that is correct behavior, not a gap. Nothing outside that intersection is
/// read, so this is NOT a "thumbnail every image on the target" pass.
///
/// Output rides in the fact's existing <see cref="Fact.Fields"/> dictionary (the established
/// per-fact extensibility point — same as <c>path</c>/<c>mechanism</c>), so no <see cref="Fact"/>
/// property and no <see cref="ForenSightJsonContext"/> change is needed. On ANY failure the fact is
/// returned untouched with NO <c>ThumbnailBase64</c> key at all (absent, not null), so a consumer's
/// <c>Fields?.["ThumbnailBase64"]</c> lookup degrades cleanly to "no preview".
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

    /// <summary>
    /// Returns <paramref name="facts"/> with a thumbnail attached to every qualifying fact (up to the
    /// aggregate <see cref="MaxTotalEmbeddedBytes"/> budget), and every other fact passed through by
    /// reference. Runs in both Live Triage and Lab Mode (§6.1.6 — this is a report-render step, not a
    /// target-facing collection pass, so <c>labMode</c> does not gate it).
    /// </summary>
    public static List<Fact> Attach(IReadOnlyList<Fact> facts, FootprintLog footprint, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(footprint);

        var result = new List<Fact>(facts.Count);
        long totalEmbeddedBytes = 0;
        var budgetExhausted = false;
        foreach (var fact in facts)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (budgetExhausted)
            {
                result.Add(fact);
                continue;
            }

            var withThumbnail = WithThumbnail(fact, footprint);
            if (withThumbnail is null)
            {
                result.Add(fact);
                continue;
            }

            var base64Length = withThumbnail.Fields.TryGetValue(ThumbnailField, out var b64) ? b64?.Length ?? 0 : 0;
            if (totalEmbeddedBytes + base64Length > MaxTotalEmbeddedBytes)
            {
                budgetExhausted = true;
                footprint.Record(FootprintKind.Other, ModuleId,
                    $"Critical Hits thumbnail: total embedded-thumbnail budget ({MaxTotalEmbeddedBytes / (1024 * 1024)}MB " +
                    "base64) reached — remaining qualifying facts in this scan will not get a thumbnail (badge-only " +
                    "rows in the Critical Hits view), to bound report-file and browser memory on a target with many " +
                    "flagged images.");
                result.Add(fact); // unmodified — the render already ran (and was already footprint-disclosed) but its output is discarded to stay under budget
                continue;
            }

            totalEmbeddedBytes += base64Length;
            result.Add(withThumbnail);
        }
        return result;
    }

    /// <summary>Null = this fact does not qualify, or nothing decodable/EXIF-bearing came back —
    /// caller keeps the original fact unmodified (no key added).</summary>
    private static Fact? WithThumbnail(Fact fact, FootprintLog footprint)
    {
        if (fact.Severity is not (Severity.High or Severity.CriticalFde or Severity.CriticalIoc))
            return null;
        if (fact.Fields is null || !fact.Fields.TryGetValue("path", out var path) || string.IsNullOrWhiteSpace(path))
            return null;

        // Not an extra read — a stat. A path whose file is gone (deleted between collection and now,
        // or a fact whose "path" is a logical/virtual location) is skipped silently: nothing was read,
        // so there is nothing to disclose.
        if (!File.Exists(path))
            return null;

        var (base64, mime, exifFields) = RenderWithWatchdog(path, footprint);
        if (base64 is null && (exifFields is null || exifFields.Count == 0))
            return null;

        var fields = new Dictionary<string, string?>(fact.Fields);
        if (base64 is not null)
        {
            fields[ThumbnailField] = base64;
            fields[MimeField] = mime;
        }
        if (exifFields is not null)
        {
            foreach (var (key, value) in exifFields)
                fields[key] = value;
        }
        return fact with { Fields = fields };
    }

    /// <summary>One render attempt's result. <see cref="Opened"/> is true only once the
    /// <see cref="FileStream"/> constructor actually succeeded — distinguishes "read the file, decode
    /// failed" from "never got a handle at all" (security-audit gate, low finding #5: logging "opened…
    /// READ-ONLY" for a file that was never actually opened asserts a target read that never
    /// happened).</summary>
    private readonly record struct RenderOutcome(string? Base64, string? Mime, bool Opened, string Detail, IReadOnlyDictionary<string, string?>? ExifFields);

    /// <summary>Runs <see cref="Render"/> under the <see cref="RenderDeadline"/> watchdog (see that
    /// field's doc comment) and performs the §4.5 footprint disclosure — one entry per file this stage
    /// actually attempted, stating the real outcome. This read is an ADDITIONAL target touch beyond
    /// whatever the emitting analyzer already did (neither EncryptionFileTriage — 4KB header only —
    /// nor KeywordHashAnalyzerModule — streamed hash, buffer not retained — still holds these bytes by
    /// the time this stage runs), so it is disclosed, never silent.</summary>
    private static (string? Base64, string? Mime, IReadOnlyDictionary<string, string?>? ExifFields) RenderWithWatchdog(string path, FootprintLog footprint)
    {
        var task = Task.Run(() => Render(path));
        if (!task.Wait(RenderDeadline))
        {
            footprint.Record(FootprintKind.Other, ModuleId,
                $"Critical Hits thumbnail: attempted to open '{Sanitize(path)}' — exceeded the " +
                $"{RenderDeadline.TotalSeconds:0}s wall-clock time budget (a hung mount, a FIFO with no " +
                "writer, or a crafted multi-frame/oversized image are the realistic causes; a blocking " +
                "open(2)/decode has no cooperative-cancellation path once entered) — abandoned and " +
                "skipped, no thumbnail. The abandoned attempt may continue running on its own worker " +
                "thread until process exit (documented residual risk — same posture this codebase's " +
                "other CFB-parse watchdog already takes for the identical unmitigable-hang shape).");
            // Observe the eventual fault so it never surfaces as an unobserved-task-exception crash.
            _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
            return default;
        }

        var outcome = task.Result;
        // Honesty on BOTH axes (security-audit gate, blocking finding #2 + low finding #5): only claim
        // "opened" when a handle actually existed, and never claim a timestamp guarantee this read path
        // cannot make — a plain read has no O_NOATIME-equivalent on this codebase's FileStream usage, so
        // atime MAY move depending on OS/mount policy (strictatime/relatime/noatime); mtime/ctime cannot
        // move under a read-only handle and that part of the old claim was correct.
        var verb = outcome.Opened ? "opened" : "attempted to open";
        footprint.Record(FootprintKind.Other, ModuleId,
            $"Critical Hits thumbnail: {verb} '{Sanitize(path)}' READ-ONLY for a bounded preview render " +
            "(additional target read beyond the emitting analyzer's; may update the file's last-access " +
            "time depending on OS/mount policy — no O_NOATIME-equivalent on this read path — mtime/ctime " +
            $"unchanged) — {outcome.Detail}.");
        return (outcome.Base64, outcome.Mime, outcome.ExifFields);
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

    private static RenderOutcome Render(string path)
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
                return new RenderOutcome(null, null, opened,
                    $"{stream.Length:N0} bytes is outside the 0 < n <= {MaxSourceBytes / (1024 * 1024)}MB " +
                    "source-size window — not decoded, no thumbnail", null);

            // Header-only sniff FIRST: format + declared (first-frame) dimensions without allocating
            // the full pixel buffer.
            var info = Image.Identify(FirstFrameOnly, stream, out var format);
            if (info is null)
                return new RenderOutcome(null, null, opened, "no recognised image format in the header — no thumbnail", null);

            var exifFields = ExtractExifFields(info.Metadata.ExifProfile);

            var declaredPixels = (long)info.Width * info.Height;
            if (declaredPixels > MaxSourcePixels)
                return new RenderOutcome(null, null, opened,
                    $"declared canvas {info.Width}x{info.Height} ({declaredPixels:N0}px) exceeds the " +
                    $"{MaxSourcePixels:N0}px decode cap (decompression-bomb guard) — not decoded, no thumbnail", exifFields);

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
                         $"{(hasAlpha ? "PNG" : "JPEG")} thumbnail embedded ({mem.Length:N0} bytes)";
            return new RenderOutcome(Convert.ToBase64String(mem.GetBuffer(), 0, (int)mem.Length), hasAlpha ? "image/png" : "image/jpeg", opened, detail, exifFields);
        }
        catch (Exception ex)
        {
            // Corrupt/truncated image, non-image content behind an image extension, an ENCRYPTED file
            // with an image extension (§0.1 — expected, not an error), an unreadable/locked file, or an
            // ImageSharp decoder refusing the bytes. All degrade to "no thumbnail on this fact"; the
            // other facts' thumbnails and the report itself are unaffected.
            return new RenderOutcome(null, null, opened, $"not decodable as an image ({ex.GetType().Name}) — no thumbnail", null);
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
