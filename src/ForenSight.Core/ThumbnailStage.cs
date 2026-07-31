using SixLabors.ImageSharp;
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
/// HOSTILE INPUT (§4.6): every byte decoded here is seized-media/attacker-controlled. Three belts —
/// a source-byte cap, a declared-pixel cap enforced from the header via <see cref="Image.Identify(Stream)"/>
/// BEFORE any full decode (the decompression-bomb pattern: tiny file, enormous declared canvas), and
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

    /// <summary>Source-size ceiling checked BEFORE any decode is attempted (§4.6 belt 1, §6.1.4).
    /// 25 MB is generous for a photo/screenshot — a flagged file above it is skipped (disclosed, no
    /// thumbnail) rather than allowed to dominate report-generation time on a target with many large
    /// flagged images. Raise only with a measured reason.</summary>
    private const long MaxSourceBytes = 25L * 1024 * 1024;

    /// <summary>Declared-canvas ceiling read from the image HEADER before the full decode (§4.6
    /// belt 2). 40 megapixels comfortably clears any real camera/screenshot image while rejecting the
    /// classic bomb (e.g. a few-KB PNG declaring 60000x60000 = 3.6 gigapixels, ~14GB decoded).</summary>
    private const long MaxSourcePixels = 40_000_000;

    /// <summary>Longest edge of the emitted thumbnail (§6.1.3, LOCKED at ≤200px).</summary>
    private const int MaxEdge = 200;

    /// <summary>
    /// Returns <paramref name="facts"/> with a thumbnail attached to every qualifying fact, and every
    /// other fact passed through by reference. Runs in both Live Triage and Lab Mode (§6.1.6 — this is
    /// a report-render step, not a target-facing collection pass, so <c>labMode</c> does not gate it).
    /// </summary>
    public static List<Fact> Attach(IReadOnlyList<Fact> facts, FootprintLog footprint, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(footprint);

        var result = new List<Fact>(facts.Count);
        foreach (var fact in facts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            result.Add(WithThumbnail(fact, footprint) ?? fact);
        }
        return result;
    }

    /// <summary>Null = this fact does not qualify, or nothing decodable came back — caller keeps the
    /// original fact unmodified (no key added).</summary>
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

        var (base64, mime) = TryRender(path, footprint);
        if (base64 is null)
            return null;

        var fields = new Dictionary<string, string?>(fact.Fields)
        {
            [ThumbnailField] = base64,
            [MimeField] = mime,
        };
        return fact with { Fields = fields };
    }

    /// <summary>Per-FILE containment (§4.6 belt 3) plus the §4.5 footprint disclosure: one entry per
    /// file this stage actually opened, stating the outcome. This read is an ADDITIONAL target touch
    /// beyond whatever the emitting analyzer already did (neither EncryptionFileTriage — 4KB header
    /// only — nor KeywordHashAnalyzerModule — streamed hash, buffer not retained — still holds these
    /// bytes by the time this stage runs), so it is disclosed, never silent.</summary>
    private static (string? Base64, string? Mime) TryRender(string path, FootprintLog footprint)
    {
        string outcome;
        (string? Base64, string? Mime) rendered = default;
        try
        {
            rendered = Render(path, out outcome);
        }
        catch (Exception ex)
        {
            // Corrupt/truncated image, non-image content behind an image extension, an ENCRYPTED file
            // with an image extension (§0.1 — expected, not an error), an unreadable/locked file, or an
            // ImageSharp decoder refusing the bytes. All degrade to "no thumbnail on this fact"; the
            // other facts' thumbnails and the report itself are unaffected.
            outcome = $"not decodable as an image ({ex.GetType().Name}) — no thumbnail";
        }

        footprint.Record(FootprintKind.Other, ModuleId,
            $"Critical Hits thumbnail: opened '{Sanitize(path)}' READ-ONLY for a bounded preview render " +
            $"(additional target read beyond the emitting analyzer's; no timestamp mutation) — {outcome}.");
        return rendered;
    }

    private static (string? Base64, string? Mime) Render(string path, out string outcome)
    {
        // Read-only open with the same share mode every other read-only open in this codebase uses
        // (see EncryptionFileTriage.TryReadHeader) — never blocks the target's own writers/deleters,
        // never opens for write, never mutates atime/mtime/ctime.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

        if (stream.Length == 0 || stream.Length > MaxSourceBytes)
        {
            outcome = $"{stream.Length:N0} bytes is outside the 0 < n <= {MaxSourceBytes / (1024 * 1024)}MB " +
                      "source-size window — not decoded, no thumbnail";
            return default;
        }

        // Header-only sniff FIRST: format + declared dimensions without allocating the pixel buffer.
        var info = Image.Identify(stream, out var format);
        if (info is null)
        {
            outcome = "no recognised image format in the header — no thumbnail";
            return default;
        }

        var declaredPixels = (long)info.Width * info.Height;
        if (declaredPixels > MaxSourcePixels)
        {
            outcome = $"declared canvas {info.Width}x{info.Height} ({declaredPixels:N0}px) exceeds the " +
                      $"{MaxSourcePixels:N0}px decode cap (decompression-bomb guard) — not decoded, no thumbnail";
            return default;
        }

        stream.Position = 0;
        using var image = Image.Load(stream);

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

        outcome = $"{info.Width}x{info.Height} -> {image.Width}x{image.Height} " +
                  $"{(hasAlpha ? "PNG" : "JPEG")} thumbnail embedded ({mem.Length:N0} bytes)";
        return (Convert.ToBase64String(mem.GetBuffer(), 0, (int)mem.Length), hasAlpha ? "image/png" : "image/jpeg");
    }

    /// <summary>Target-controlled paths reach the footprint log verbatim otherwise — strip control
    /// characters so a crafted filename cannot inject line breaks/escapes into the disclosure record.</summary>
    private static string Sanitize(string s)
    {
        foreach (var c in s)
            if (char.IsControl(c))
                return new string(Array.ConvertAll(s.ToCharArray(), ch => char.IsControl(ch) ? '�' : ch));
        return s;
    }
}
