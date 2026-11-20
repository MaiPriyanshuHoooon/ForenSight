using System.Runtime.InteropServices;
using System.Security.Cryptography;
using UglyToad.PdfPig.Content;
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

    /// <summary>R3-9. The long edge a large image is screened at before it is OCR'd for real.
    /// MEASURED on this host against the real sidecar tesseract 5.5.1, 2026-09-21 (fixtures and
    /// timings in docs/ANALYSIS-WINDOWS-NOISE-R3.md):
    ///
    ///   photograph, 5000px long edge  7.07s | 4000px 6.74s | 3000px 6.26s | 2500px 1.49s | 2000px 0.98s
    ///
    /// The cost is a CLIFF between 3000 and 2500, not a curve, and it is driven by CONTENT as much as
    /// by pixel count: the same 5000x2814 canvas costs 7.07s as a photograph and 0.70s as a clean
    /// document, because what burns the time is tesseract's layout analysis over high-frequency
    /// natural detail, looking for text that is not there.</summary>
    private const int ScreeningLongEdge = 2000;

    // Tesseract's OpenMP build starts a thread per core in EVERY process; with one process per core
    // already running in parallel that is cores² threads thrashing. Tesseract's own docs prescribe this.
    // TMP/TEMP/TMPDIR point at the run's scratch root so tesseract's own temp files never land on the target.
    private static readonly IReadOnlyDictionary<string, string> SingleThreaded =
        new Dictionary<string, string> { ["OMP_THREAD_LIMIT"] = "1" };

    // Max PDF pages rasterized+OCR'd per file (§6 Q8) — bounds worst-case OCR wall-clock on a
    // huge scanned PDF; pages beyond this are disclosed as not-scanned, never silently dropped.
    public const int MaxOcrPagesPerPdf = 20;

    /// <summary>
    /// The tesseract CLI for THIS host, resolved out of the sidecar's per-platform OCR tree.
    ///
    /// One sidecar (one USB stick) is carried between a Windows, a macOS and a Linux target in the
    /// same job, so the OCR payload cannot be a single file called <c>ocr/tesseract</c>: a macOS
    /// Mach-O and a Linux ELF collide on that one name, and whichever was provisioned last silently
    /// wins. The symptom is invisible by construction — <see cref="OcrImageAsync"/> treats a binary
    /// that will not exec as a disclosed skip, so a wrong-ABI tesseract looks exactly like an
    /// unprovisioned one: no OCR text, no error. That is the CLAUDE.md broken-vs-legitimately-empty
    /// trap, so the layout separates the platforms instead:
    ///
    ///   ocr/&lt;os&gt;-&lt;arch&gt;/tesseract(.exe)   the per-platform binary + its dependency closure
    ///   ocr/tessdata/&lt;lang&gt;.traineddata      SHARED — language models are pure data, ABI-free
    ///
    /// An arch-agnostic <c>ocr/&lt;os&gt;/</c> directory is accepted next (a distro-static build that
    /// genuinely covers both arches), and the historical flat <c>ocr/tesseract</c> is still honoured
    /// last so an already-provisioned single-OS stick keeps working unchanged.
    /// </summary>
    public static string TesseractBinaryPath(CollectionContext context)
    {
        var ocr = Path.Combine(context.SidecarBaseDirectory, "ocr");
        var exe = OperatingSystem.IsWindows() ? "tesseract.exe" : "tesseract";

        foreach (var dir in PlatformSidecarDirectories())
        {
            var candidate = Path.Combine(ocr, dir, exe);
            if (File.Exists(candidate))
                return candidate;
        }

        // Nothing provisioned for this platform: return the per-platform path rather than the legacy
        // one, so the caller's "not provisioned" disclosure names the directory an operator should
        // actually populate.
        var flat = Path.Combine(ocr, exe);
        return File.Exists(flat) ? flat : Path.Combine(ocr, PlatformSidecarDirectories()[0], exe);
    }

    /// <summary>Sidecar OCR directory names for this host, most specific first.</summary>
    internal static string[] PlatformSidecarDirectories() =>
        PlatformSidecarDirectories(
            OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "macos" : "linux",
            RuntimeInformation.ProcessArchitecture switch
            {
                Architecture.Arm64 => "arm64",
                Architecture.X64 => "x64",
                Architecture.X86 => "x86",
                Architecture.Arm => "arm",
                _ => RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
            });

    /// <summary>The same resolution for an EXPLICIT os/arch, so the Windows-on-ARM fallback below is
    /// testable from a macOS or Linux dev host rather than only on the one platform it applies to.
    ///
    /// WINDOWS-ON-ARM: an ARM64 Windows host must fall back to the <c>windows-x64</c> bundle, because
    /// no native ARM64 Windows tesseract is published by anyone — conda-forge's <c>win-arm64</c>
    /// channel (the source <c>tools/bundle-tesseract-windows.py</c> uses) carries 2,676 packages and
    /// neither <c>tesseract</c> nor <c>leptonica</c>, against 500k packages with both on
    /// <c>win-64</c>. Windows on ARM runs x64 PROCESSES under the OS's built-in emulation, and this
    /// module only ever spawns tesseract as a child process (never P/Invoke — see the class remarks),
    /// so the x64 bundle IS the Windows bundle on both architectures. Verified on a real Windows 11
    /// Pro ARM64 10.0.26100 host: the vendored x64 tesseract 5.5.3 reports "Found SSE4.1", exits 0,
    /// and transcribes a known probe image at 94.6% mean confidence.
    ///
    /// Without this, an ARM64 Windows scan looked for <c>windows-arm64</c>, found nothing, and
    /// disclosed OCR as "not provisioned" — indistinguishable from an image with no text, which is
    /// exactly the broken-vs-legitimately-empty trap this file's remarks describe. A native
    /// <c>windows-arm64</c> bundle still wins if an operator ever provisions one.</summary>
    internal static string[] PlatformSidecarDirectories(string os, string arch) =>
        os == "windows" && arch == "arm64"
            ? new[] { "windows-arm64", "windows-x64", "windows" }
            : new[] { $"{os}-{arch}", os };

    public static string TessdataDir(CollectionContext context) =>
        Path.Combine(context.SidecarBaseDirectory, "ocr", "tessdata");

    /// <summary>The tesseract <c>-l</c> language argument, derived from what is actually on the
    /// sidecar. This IS the Gateway #9 §6 Q6 override model — "English (eng) default on the sidecar;
    /// operator-overridable by dropping extra .traineddata on the USB (same override model as
    /// keyword lists)" — which was specified but never implemented: the language was hardcoded to
    /// "eng", so dropping hin.traineddata on the stick changed nothing.
    ///
    /// That is not cosmetic for LEA casework. An Indian Aadhaar/PAN card is BILINGUAL (Devanagari +
    /// Latin). Verified on a real bilingual Aadhaar scan: with eng alone, tesseract tries to read
    /// Devanagari as Latin and emits garbage that also corrupts the English around it
    /// ("oF fefel/DOB", "gea/ MALE"); with eng+hin the English fields come out clean. Same applies
    /// to any non-Latin-script evidence.
    ///
    /// "osd" is excluded — it is an orientation/script-detection model, not a language, and passing
    /// it to -l makes tesseract fail. English is placed first when present because tesseract treats
    /// the first language as primary.</summary>
    public static string OcrLanguages(CollectionContext context)
    {
        var tessdata = TessdataDir(context);
        List<string> langs;
        try
        {
            langs = Directory.EnumerateFiles(tessdata, "*.traineddata")
                // An AppleDouble twin is a 4 KB blob, never a language model — see SidecarBase.
                .Where(f => !SidecarBase.IsFilesystemMetadata(Path.GetFileName(f)))
                .Select(Path.GetFileNameWithoutExtension)
                .Where(n => !string.IsNullOrEmpty(n) && !string.Equals(n, "osd", StringComparison.OrdinalIgnoreCase))
                .Select(n => n!)
                .OrderBy(n => n == "eng" ? 0 : 1)
                .ThenBy(n => n, StringComparer.Ordinal)
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "eng";
        }
        // No .traineddata at all is already handled by the caller's Directory.Exists/File.Exists
        // provisioning guard; "eng" is the honest fallback rather than an empty -l argument.
        return langs.Count == 0 ? "eng" : string.Join('+', langs);
    }

    // Max embedded images pulled per scanned page. A scanned page is ONE full-page image by
    // construction; this small allowance covers a scanner that tiles a page into strips without
    // letting a crafted PDF with thousands of 1x1 images turn one page into an OCR bomb.
    private const int MaxImagesPerPage = 4;

    public readonly record struct OcrResult(string? Text, double? Confidence, bool Truncated, string? Error);

    // Per-scan OCR counters + the identical-file result cache; keyed off the CollectionContext like DisclosedSidecarBinaries so a second scan in one process starts clean.
    private sealed class OcrStats
    {
        public long ScreenSpawns, FullSpawns, ScreenTicks, FullTicks, StdinScreens, FileScreens, Reused, Hashed, HashTicks;
        public volatile bool StdinBroken;
        public readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Path, OcrResult Result)> BySha256 = new();
    }
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<CollectionContext, OcrStats> StatsByScan = new();
    private static OcrStats StatsFor(CollectionContext context) => StatsByScan.GetValue(context, _ => new OcrStats());

    private static double Secs(long ticks) => (double)ticks / System.Diagnostics.Stopwatch.Frequency;

    private const int MaxListedReuses = 50;

    /// <summary>ONE aggregate line for the whole scan (not per spawn): screen vs full spawn counts and summed wall seconds, so the
    /// OMP_THREAD_LIMIT=1 fix and the stdin/reuse savings are measurable from a single footprint entry. Counters reset after emitting.</summary>
    public static void RecordTimingSummary(string moduleId, CollectionContext context)
    {
        var st = StatsFor(context);
        var screen = Interlocked.Exchange(ref st.ScreenSpawns, 0);
        var full = Interlocked.Exchange(ref st.FullSpawns, 0);
        var reused = Interlocked.Exchange(ref st.Reused, 0);
        var hashed = Interlocked.Exchange(ref st.Hashed, 0);
        var screenTicks = Interlocked.Exchange(ref st.ScreenTicks, 0);
        var fullTicks = Interlocked.Exchange(ref st.FullTicks, 0);
        var hashTicks = Interlocked.Exchange(ref st.HashTicks, 0);
        var viaStdin = Interlocked.Exchange(ref st.StdinScreens, 0);
        var viaFile = Interlocked.Exchange(ref st.FileScreens, 0);
        if (screen + full + reused + hashed == 0) return;
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Text recognition on images started the OCR tool {screen + full:N0} times. OCR timing: {screen} screening start{(screen == 1 ? "" : "s")} ({Secs(screenTicks):0.0}s summed child wall-clock, avg {(screen == 0 ? 0 : Secs(screenTicks) / screen):0.0}s; " +
            $"{viaStdin} fed the downscaled PNG on stdin, {viaFile} via a scratch PNG file) + {full} full-resolution spawn{(full == 1 ? "" : "s")} " +
            $"({Secs(fullTicks):0.0}s summed, avg {(full == 0 ? 0 : Secs(fullTicks) / full):0.0}s) with OMP_THREAD_LIMIT=1; " +
            $"{reused} image{(reused == 1 ? "" : "s")} reused an identical file's OCR text instead of spawning{(reused > MaxListedReuses ? $" (only the first {MaxListedReuses} are listed individually above)" : "")}, from {hashed} image{(hashed == 1 ? "" : "s")} SHA-256-hashed before OCR ({Secs(hashTicks):0.0}s summed). " +
            "Summed child wall-clock exceeds elapsed scan time since spawns run in parallel; each spawn's own wall time is inflated by CPU contention between them.");
    }

    /// <summary>OCRs one standalone raster image (PNG/JPG/TIFF/BMP) via the sidecar tesseract CLI.
    /// Returns a degraded (Error-set) result if tesseract/tessdata are not provisioned — never
    /// throws, never fakes a transcription.</summary>
    public static async Task<OcrResult> OcrImageAsync(string moduleId, string imagePath, CollectionContext context, CancellationToken ct)
        => await OcrImageAsync(moduleId, imagePath, context, scratchDir: null, ct);

    /// <summary>As above, plus the R3-9 screening pass when <paramref name="scratchDir"/> is supplied:
    /// a large image is OCR'd once at <see cref="ScreeningLongEdge"/> and only re-OCR'd at full
    /// resolution if that cheap pass found any text at all.
    ///
    /// WHY A SCREEN AND NOT A CAP. The obvious fix was to downscale every image before the spawn and
    /// keep only the fast result. Measured against a document fixture carrying text at seven sizes,
    /// that loses evidence: at 2400px the 16px and 12px lines disappear, and the email address comes
    /// back as 'tharrington@...' instead of 't.harrington@...'. A dropped character is not a cosmetic
    /// loss in this codebase — UI.md fixes Medium→High promotion on a CHECKSUM (Luhn, Base58Check,
    /// EIP-55), so one corrupted digit in a card number or a wallet address silently demotes a High
    /// finding, and the operator's standing call is that recall outranks noise.
    ///
    /// Screening keeps both. The expensive images are overwhelmingly photographs with NO text, which
    /// have nothing to lose by being judged at 2000px: measured, the photograph fixture yields 0
    /// alphanumeric characters at 2000px and the document fixture yields 166. A text-bearing image
    /// still gets its full-resolution pass, so its characters are exactly what they always were, at a
    /// cost of one extra ~1s screen.
    ///
    /// THE CEILING, disclosed rather than hidden: an image whose ONLY text is too small to survive the
    /// downscale is screened out and never OCR'd at full resolution. The threshold is therefore ANY
    /// recognised alphanumeric character, not a word count or a confidence floor.</summary>
    public static async Task<OcrResult> OcrImageAsync(
        string moduleId, string imagePath, CollectionContext context, string? scratchDir, CancellationToken ct)
    {
        var st = StatsFor(context);
        // Same bytes -> same text: hash first and reuse a prior transcription for an identical file. Only error-free results are cached.
        // ponytail: two identical files OCR'd at the same instant both spawn (completed results only); add in-flight sharing if duplicates prove common.
        string? sha = null;
        var hashStart = System.Diagnostics.Stopwatch.GetTimestamp();
        sha = await ContentIdentity.For(context).Sha256Async(imagePath, ct);   // the scan-wide digest: ContentExtraction stamps source_doc_sha256 from the same one
        Interlocked.Add(ref st.HashTicks, System.Diagnostics.Stopwatch.GetTimestamp() - hashStart);
        if (sha is not null)
        {
            Interlocked.Increment(ref st.Hashed);
            if (st.BySha256.TryGetValue(sha, out var prior))
            {
                // Only the first MaxListedReuses reuses get their own line; the summary carries the full count.
                ContentIdentity.For(context).NoteOcrAvoided();
                if (Interlocked.Increment(ref st.Reused) <= MaxListedReuses)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: the text of {Path.GetFileName(imagePath)} was copied from an identical image. OCR reused from '{prior.Path}' for '{imagePath}' (same SHA-256 {sha}); no tesseract was started; the transcription is byte-for-byte what OCR of this file would produce.");
                return prior.Result;
            }
        }
        var result = await OcrImageCoreAsync(moduleId, imagePath, context, scratchDir, st, ct);
        if (sha is not null && result.Error is null)
            st.BySha256.TryAdd(sha, (imagePath, result));
        return result;
    }

    private static async Task<OcrResult> OcrImageCoreAsync(
        string moduleId, string imagePath, CollectionContext context, string? scratchDir, OcrStats st, CancellationToken ct)
    {
        var binary = TesseractBinaryPath(context);
        var tessdata = TessdataDir(context);
        if (!File.Exists(binary) || !Directory.Exists(tessdata))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: text recognition was skipped for {Path.GetFileName(imagePath)} because the OCR tool is missing. OCR skipped for '{imagePath}': the vendored tesseract acquirer " +
                $"('{binary}') or tessdata ('{tessdata}') is not provisioned on the USB sidecar. Lab-side " +
                "provisioning, out of this build's scope — an absent OCR sidecar is a normal shape, " +
                "not a failure; no transcription was fabricated.");
            return new OcrResult(null, null, false, "tesseract/tessdata not provisioned on sidecar");
        }

        DiscloseBinaryOnce(moduleId, "tesseract", binary, context);
        DiscloseLanguagesOnce(moduleId, tessdata, context);

        // Gateway #4 §6 L2 hardening: a candidate path starting with '-' must never be misread as
        // an option by the child's OWN argument parser (ArgumentList already rules out shell
        // injection; this is about the CHILD tool's parsing, a separate concern). Verified against
        // the real tesseract 5.5.1 binary that it does NOT honor a literal "--" end-of-options
        // marker (it tries to open "--" itself as the input file and fails) — so the actual fix is
        // Path.GetFullPath(): an absolute path always starts with '/' (or a drive letter on
        // Windows), which no sane CLI arg parser will ever mistake for a flag, tesseract included.
        var absoluteImagePath = Path.GetFullPath(imagePath);

        // "stdout" as the output-base tells tesseract to write to stdout instead of a file (never
        // touches the target/sidecar with an output file); TSV output gives per-word confidence AND
        // text in one invocation, avoiding a second spawn just to get a confidence figure.
        //
        // REAL-HOST FIX: this used to pass a trailing bare "tsv" argument — tesseract resolves that
        // as a CONFIG NAME, read from '<tessdata>/configs/tsv'. A sidecar provisioned with just
        // 'eng.traineddata' (which is exactly what the provisioning step ships) has no 'configs/'
        // directory, so tesseract printed "read_params_file: Can't open tsv", silently FELL BACK to
        // plain-text output, and still exited 0 — after which ParseTsv found no TSV rows and
        // returned an empty transcription with NO error. Verified against the real tesseract 5.5.1
        // binary on a macOS arm64 host. '<tessdata>/configs/tsv' contains exactly one line,
        // "tessedit_create_tsv 1", so setting that variable directly with -c gets identical output
        // while removing the configs/ directory from the sidecar's provisioning contract entirely.
        var languages = OcrLanguages(context);

        // R3-9 screening pass. Anything that goes wrong here — an undecodable image, a scratch write
        // that fails, a screen that finds text — falls through to the full-resolution OCR below, so a
        // failure of the optimisation can only cost time, never recall.
        if (scratchDir is not null && Directory.Exists(scratchDir))
        {
            // The helper is itself the gate: it refuses an image already within ScreeningLongEdge, so anything
            // at or under the cap is never screened and takes the unchanged path.
            var (attempted, screen, downscaleNote) = await ScreenAsync(binary, absoluteImagePath, imagePath, languages, tessdata, scratchDir, moduleId, context, st, ct);
            if (attempted && screen.HasValue && !screen.Value.Text.Any(char.IsLetterOrDigit))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: {Path.GetFileName(imagePath)} was not read for text because it appears to hold none. OCR of '{imagePath}' was screened out: a {ScreeningLongEdge}px " +
                    $"proxy ({downscaleNote}) yielded no alphanumeric character at all, so the image was not " +
                    "OCR'd at full resolution. Measured basis: a photograph costs ~7x more to OCR than the " +
                    "same canvas as a document, and yields nothing. Disclosed ceiling: an image whose only " +
                    "text is too small to survive the downscale is screened out here and its text is not " +
                    "recovered. Any single recognised character is enough to send an image to the full pass.");
                return new OcrResult(null, null, false, null);
            }
        }

        var args = new List<string> { absoluteImagePath, "stdout", "-l", languages, "--tessdata-dir", tessdata, "-c", "tessedit_create_tsv=1" };
        var fullStart = System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            Interlocked.Increment(ref st.FullSpawns);
            var (exit, stdout, stderr) = await ProcessRunner.RunAsync(
                binary, args, moduleId, "OCR (tesseract)", context.Footprint, ct, timeout: OcrTimeBudget, environment: SingleThreaded, tempDirectory: context.ScratchDirectory);
            if (exit != 0 && string.IsNullOrWhiteSpace(stdout))
                return new OcrResult(null, null, false, $"tesseract exited {exit}: {Truncate(stderr, 200)}");

            var (text, confidence, looksLikeTsv) = ParseTsv(stdout);

            // TRIPWIRE for the bug class above (CLAUDE.md real-host gate: "a broken collector and a
            // correct-but-empty collector are indistinguishable"). Tesseract produced output, but not
            // in the TSV shape we asked for — that is a BROKEN INVOCATION (wrong arg contract, an
            // incompatible tesseract build), never a legitimate "this image has no text". Report it
            // as an error so it surfaces instead of masquerading as an empty transcription.
            if (!looksLikeTsv && !string.IsNullOrWhiteSpace(stdout))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: OCR of '{imagePath}' returned output that is not the requested TSV " +
                    "format — the sidecar tesseract build does not honour '-c tessedit_create_tsv=1'. This is a " +
                    "provisioning/compatibility fault, not an image with no text; no transcription was recorded " +
                    $"rather than a silently empty one. First bytes: '{Truncate(stdout.TrimStart(), 120)}'.");
                return new OcrResult(null, null, false, "tesseract did not emit TSV output (sidecar binary incompatible)");
            }

            var (capped, truncated) = ContentExtraction.CapText(text);
            return new OcrResult(capped, confidence, truncated, null);
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: text recognition failed for {Path.GetFileName(imagePath)}. OCR invocation failed for '{imagePath}' ({ex.GetType().Name}: {ex.Message}). Treated as no transcription for this file.");
            return new OcrResult(null, null, false, $"{ex.GetType().Name}: {ex.Message}");
        }
        finally { Interlocked.Add(ref st.FullTicks, System.Diagnostics.Stopwatch.GetTimestamp() - fullStart); }
    }

    /// <summary>The R3-9 screen: downscale to the proxy and OCR it. The proxy is fed to tesseract on STDIN (no multi-MB scratch write+read);
    /// if that spawn fails, one retry goes through a scratch PNG, and success there marks stdin as unusable for the rest of the scan
    /// (a tesseract build that cannot read PNG from stdin) so the cost is paid once. Attempted=false means no proxy was made (image already small/undecodable).</summary>
    private static async Task<(bool Attempted, (string Text, double? Confidence)? Result, string? Note)> ScreenAsync(
        string binary, string absoluteImagePath, string imagePath, string languages, string tessdata, string scratchDir,
        string moduleId, CollectionContext context, OcrStats st, CancellationToken ct)
    {
        if (!st.StdinBroken)
        {
            if (!ThumbnailStage.TryDownscaleToPng(absoluteImagePath, ScreeningLongEdge, out var png, out var note))
                return (false, null, note);
            var (viaStdin, stdinTimedOut) = await SpawnTesseractAsync(binary, "stdin", png, imagePath, languages, tessdata, moduleId, context, st, ct);
            if (viaStdin is not null)
            {
                Interlocked.Increment(ref st.StdinScreens);
                return (true, viaStdin, note);
            }
            // A 60 s timeout says nothing about stdin support: no retry, no verdict; the caller's full pass runs as for any failed screen.
            if (stdinTimedOut) return (true, null, note);
            var retried = await ScreenViaFileAsync(binary, absoluteImagePath, imagePath, languages, tessdata, scratchDir, moduleId, context, st, ct);
            if (retried.Result is not null && !st.StdinBroken)
            {
                st.StdinBroken = true;
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Content Extraction: OCR screen of '{imagePath}' failed with the PNG proxy on tesseract's stdin but succeeded through a scratch PNG file — " +
                    "this tesseract build is treated as unable to read PNG from stdin; the rest of this scan screens through scratch PNG files (same results, slower).");
            }
            return (true, retried.Result, note);
        }
        return await ScreenViaFileAsync(binary, absoluteImagePath, imagePath, languages, tessdata, scratchDir, moduleId, context, st, ct);
    }

    private static async Task<(bool Attempted, (string Text, double? Confidence)? Result, string? Note)> ScreenViaFileAsync(
        string binary, string absoluteImagePath, string imagePath, string languages, string tessdata, string scratchDir,
        string moduleId, CollectionContext context, OcrStats st, CancellationToken ct)
    {
        var proxyPath = Path.Combine(scratchDir, $"ocrscreen_{Guid.NewGuid():N}.png");
        if (!ThumbnailStage.TryDownscale(absoluteImagePath, ScreeningLongEdge, proxyPath, out var note))
            return (false, null, note);
        try
        {
            var (r, _) = await SpawnTesseractAsync(binary, proxyPath, ReadOnlyMemory<byte>.Empty, imagePath, languages, tessdata, moduleId, context, st, ct);
            if (r is not null) Interlocked.Increment(ref st.FileScreens);
            return (true, r, note);
        }
        finally
        {
            // The proxy is ephemeral by construction — purged the moment it has served, so a long walk cannot accumulate scratch.
            try { File.Delete(proxyPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>One tesseract spawn, for the R3-9 screening pass only. Null means the screen could not
    /// be trusted (spawn failed, or the output was not the TSV shape we asked for) — the caller then
    /// runs the full-resolution pass, because "the screen broke" must never be read as "no text".
    /// <paramref name="imageArg"/> is "stdin" when <paramref name="stdinPng"/> carries the image.</summary>
    private static async Task<((string Text, double? Confidence)? Result, bool TimedOut)> SpawnTesseractAsync(
        string binary, string imageArg, ReadOnlyMemory<byte> stdinPng, string sourcePath, string languages, string tessdata, string moduleId,
        CollectionContext context, OcrStats st, CancellationToken ct)
    {
        var args = new List<string> { imageArg, "stdout", "-l", languages, "--tessdata-dir", tessdata, "-c", "tessedit_create_tsv=1" };
        var start = System.Diagnostics.Stopwatch.GetTimestamp();
        Interlocked.Increment(ref st.ScreenSpawns);
        try
        {
            var label = stdinPng.IsEmpty ? "OCR screen (tesseract)" : $"OCR screen (tesseract, stdin proxy of '{sourcePath}')";
            var (exit, stdout, _) = await ProcessRunner.RunAsync(
                binary, args, moduleId, label, context.Footprint, ct, timeout: OcrTimeBudget, environment: SingleThreaded, stdinBytes: stdinPng, tempDirectory: context.ScratchDirectory);
            if (exit != 0 && string.IsNullOrWhiteSpace(stdout)) return (null, false);
            var (text, confidence, looksLikeTsv) = ParseTsv(stdout);
            if (!looksLikeTsv && !string.IsNullOrWhiteSpace(stdout)) return (null, false);
            return ((text ?? string.Empty, confidence), false);
        }
        catch (TimeoutException) { return (null, true); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return (null, false);
        }
        finally { Interlocked.Add(ref st.ScreenTicks, System.Diagnostics.Stopwatch.GetTimestamp() - start); }
    }

    /// <summary>Extracts the embedded page images from an image-only/scanned PDF (bounded to
    /// <see cref="MaxOcrPagesPerPdf"/> pages) into the caller-owned ephemeral scratch dir, then OCRs
    /// each — the §6 Q4 image-only-PDF path. Scratch PNGs are purged as soon as each is OCR'd, and
    /// the caller's try/finally purges the directory (the same ephemeral-scratch discipline as the
    /// browser WAL-copy path); this method never writes anywhere else.
    ///
    /// ROOT-CAUSE FIX (verified on a real macOS arm64 host): this used to shell out to a vendored
    /// "pdfium_test" CLI on the sidecar, which meant every scanned PDF on every OS degraded to
    /// "pdfium rasterizer not provisioned on sidecar" and produced NO text. That binary was never
    /// provisionable: the pdfium project (bblanchon/pdfium-binaries, the BSD-3 source §6 Q5 locked)
    /// publishes SHARED LIBRARIES ONLY (pdfium.dll / libpdfium.dylib / libpdfium.so) — "pdfium_test"
    /// is a Chromium-internal test harness that ships in no release, on any OS. The two ways to
    /// reach it were both closed: P/Invoking libpdfium is Option B, REJECTED by the gateway on
    /// hostile-file process-isolation grounds, and building pdfium_test from source is a Chromium
    /// depot_tools build we would then own on three platforms.
    ///
    /// So the rasterizer requirement is removed instead of provisioned. A scanned PDF is, by
    /// construction, a page-sized raster image wrapped in a PDF container — the bytes we need are
    /// already IN the file, so they can be pulled out with the pure-managed PdfPig that is already
    /// referenced for Tier-1 text (PngFromPdfImageFactory), with no native rasterizer, no new
    /// dependency, and identical behaviour on Windows/macOS/Linux. Tesseract remains the only
    /// native sidecar binary this module needs.
    ///
    /// Honest limit of the substitution: this recovers embedded RASTER images, it does not RENDER a
    /// page. A PDF whose page is drawn as vectors/curves with no text layer and no embedded image
    /// (rare — that shape is not what a scanner produces) yields nothing here, and is disclosed as
    /// such rather than silently returning empty.</summary>
    public static async Task<OcrResult> RasterizeAndOcrPdfAsync(
        string moduleId, string pdfPath, string scratchDir, int knownPageCount, CollectionContext context, CancellationToken ct)
    {
        // Fail fast on the tesseract half before doing any image work — extracting page images we
        // then cannot OCR is pure wasted I/O, and the operator needs the SAME actionable message.
        var binary = TesseractBinaryPath(context);
        var tessdata = TessdataDir(context);
        if (!File.Exists(binary) || !Directory.Exists(tessdata))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: {Path.GetFileName(pdfPath)} is a scanned PDF and its text could not be read because the OCR tool is missing. '{pdfPath}' has no extractable text layer, and the " +
                $"vendored tesseract ('{binary}') or tessdata ('{tessdata}') is not provisioned on the USB sidecar " +
                "— OCR skipped, disclosed honestly (no fabricated transcription). Provision it with " +
                "tools/provision-sidecar.py --only ocr.");
            return new OcrResult(null, null, false, "tesseract/tessdata not provisioned on sidecar");
        }

        if (knownPageCount > MaxOcrPagesPerPdf)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: only the first {MaxOcrPagesPerPdf} pages of {Path.GetFileName(pdfPath)} were read for text. '{pdfPath}' has {knownPageCount} pages; " +
                $"OCR is capped at {MaxOcrPagesPerPdf} pages and the remaining pages were not read this run.");

        // §6 Q8 "OCR per-file time budget" — AGGREGATE across every page of THIS file, not just
        // OcrTimeBudget per individual tesseract spawn: a 20-page scanned PDF spawning tesseract
        // once per page could otherwise legitimately run ~20x a single page's budget before any
        // timeout ever fired. Once the aggregate deadline passes, stop OCR'ing further pages, keep
        // whatever was already transcribed, and mark the result truncated+disclosed.
        var deadline = DateTime.UtcNow + AggregateOcrDeadlinePerFile;
        var sb = new StringBuilder();
        var confidences = new List<double>();
        var truncated = false;
        var pagesSkippedByDeadline = 0;
        var imagesFound = 0;
        var imagesUndecodable = 0;

        try
        {
            // Same read-only, share-permissive open posture as every other extractor in this module.
            using var stream = new FileStream(pdfPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var document = UglyToad.PdfPig.PdfDocument.Open(stream);
            var pagesToRead = Math.Min(document.NumberOfPages, MaxOcrPagesPerPdf);

            for (var pageNumber = 1; pageNumber <= pagesToRead; pageNumber++)
            {
                ct.ThrowIfCancellationRequested();
                if (DateTime.UtcNow >= deadline)
                {
                    pagesSkippedByDeadline++;
                    continue;
                }

                var imagesThisPage = 0;
                foreach (var image in document.GetPage(pageNumber).GetImages())
                {
                    if (imagesThisPage >= MaxImagesPerPage || DateTime.UtcNow >= deadline)
                        break;
                    imagesThisPage++;
                    imagesFound++;

                    // PdfPig decodes the embedded image to PNG in managed code, but returns false
                    // for encodings it has no decoder for. Verified on a real host: the single most
                    // common scanned-PDF encoding, /DCTDecode, is one of those — and it is exactly
                    // the case we must not lose, because a DCTDecode stream's raw bytes ARE a
                    // complete JPEG file, which tesseract/leptonica reads natively. So fall back to
                    // handing the raw stream straight to tesseract with the right extension instead
                    // of counting a perfectly OCR-able scan as undecodable.
                    var (imageBytes, imageExtension) = DecodeEmbeddedImage(image);
                    if (imageBytes is null)
                    {
                        imagesUndecodable++;
                        continue;
                    }

                    var pageImagePath = Path.Combine(scratchDir, $"page_{pageNumber}_{imagesThisPage}_{Guid.NewGuid():N}{imageExtension}");
                    try
                    {
                        await File.WriteAllBytesAsync(pageImagePath, imageBytes, ct);
                        var pageResult = await OcrImageAsync(moduleId, pageImagePath, context, ct);
                        if (pageResult.Text is { Length: > 0 })
                            sb.Append(pageResult.Text).Append('\n');
                        if (pageResult.Confidence is { } c)
                            confidences.Add(c);
                        if (pageResult.Truncated)
                            truncated = true;
                    }
                    finally
                    {
                        // Purge each extracted page image as soon as it is OCR'd — never left in
                        // scratch longer than needed, even if OCR of it threw.
                        ContentExtraction.TryDelete(pageImagePath);
                    }

                    if (sb.Length >= ContentExtraction.MaxExtractedTextChars)
                    {
                        truncated = true;
                        break;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: embedded-image extraction failed for scanned PDF '{pdfPath}' — {ex.GetType().Name}: {ex.Message}.");
            return new OcrResult(null, null, false, $"{ex.GetType().Name}: {ex.Message}");
        }

        if (pagesSkippedByDeadline > 0)
        {
            truncated = true;
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: {Path.GetFileName(pdfPath)} ran out of time for text recognition. '{pdfPath}' hit the {AggregateOcrDeadlinePerFile.TotalSeconds:0}s aggregate " +
                $"per-file OCR time budget, and {pagesSkippedByDeadline} remaining page{(pagesSkippedByDeadline == 1 ? " was" : "s were")} not read this run.");
        }

        var (capped, capTruncated) = ContentExtraction.CapText(sb.ToString());
        if (capped.Length == 0)
        {
            // Distinguish the three empty shapes for the operator instead of one blank result: no
            // embedded image at all (a vector-drawn page this managed path genuinely cannot reach),
            // images present but undecodable, or images OCR'd to nothing.
            var reason = imagesFound == 0
                ? "no text layer and no embedded page image to OCR (a vector-drawn page — this build extracts embedded raster images, it does not render pages)"
                : imagesUndecodable >= imagesFound
                    ? $"no text layer; all {imagesFound} embedded page image{(imagesFound == 1 ? "" : "s")} use an encoding PdfPig cannot decode (e.g. JBIG2/JPX)"
                    : "no text layer and OCR of the embedded page image(s) produced nothing";
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: scanned PDF '{pdfPath}' produced no transcription — {reason}.");
            return new OcrResult(null, null, false, reason);
        }

        if (imagesUndecodable > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: '{pdfPath}' — {imagesUndecodable} of {imagesFound} embedded page image{(imagesFound == 1 ? "" : "s")} " +
                "could not be decoded by the managed PdfPig image path and were not OCR'd; the transcription " +
                "below covers only the decodable remainder.");

        return new OcrResult(capped, confidences.Count > 0 ? confidences.Average() : null, truncated || capTruncated, null);
    }

    /// <summary>Turns one embedded PDF image into bytes tesseract can open, plus the file extension
    /// those bytes need. Managed PNG conversion first; on the encodings PdfPig has no decoder for,
    /// sniff the RAW stream and pass it through when it is already a self-contained image file that
    /// leptonica reads (JPEG from /DCTDecode, JPEG 2000 from /JPXDecode). Returns (null, "") only
    /// when the bytes are genuinely unusable — e.g. JBIG2, which is neither PNG-convertible here nor
    /// a standalone file format. Sniffing magic bytes rather than reading the /Filter entry keeps
    /// this independent of PdfPig's token API and correct for chained filters, where the LAST filter
    /// is what the raw bytes actually carry.</summary>
    private static (byte[]? Bytes, string Extension) DecodeEmbeddedImage(IPdfImage image)
    {
        if (image.TryGetPng(out var png) && png is { Length: > 0 })
            return (png, ".png");

        byte[] raw;
        try { raw = image.RawBytes.ToArray(); }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException) { return (null, ""); }
        if (raw.Length < 12)
            return (null, "");

        // JPEG (/DCTDecode): SOI marker FF D8 FF.
        if (raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF)
            return (raw, ".jpg");
        // JPEG 2000 (/JPXDecode): either the JP2 box signature or a raw codestream SOC marker.
        if (raw[0] == 0x00 && raw[1] == 0x00 && raw[2] == 0x00 && raw[3] == 0x0C && raw[4] == 0x6A && raw[5] == 0x50)
            return (raw, ".jp2");
        if (raw[0] == 0xFF && raw[1] == 0x4F && raw[2] == 0xFF && raw[3] == 0x51)
            return (raw, ".j2k");

        return (null, "");
    }

    /// <summary>Disclose which OCR language models this scan actually used — once per scan, keyed
    /// off the same per-CollectionContext set the binary disclosure uses. An OCR transcription is
    /// evidence, and its accuracy depends on the language set, so the reader of a footprint log must
    /// be able to see that a Devanagari document was read with eng-only (and is therefore suspect).</summary>
    private static void DiscloseLanguagesOnce(string moduleId, string tessdata, CollectionContext context)
    {
        if (!context.DisclosedSidecarBinaries.TryAdd("tessdata-langs:" + tessdata, true))
            return;
        var languages = OcrLanguages(context);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Content Extraction: OCR language set = '{languages}' (from the .traineddata files present in " +
            $"'{tessdata}'). Add languages by dropping more .traineddata there. Text in a script not covered " +
            "by this set is transcribed unreliably or not at all — a bilingual identity document read with " +
            "eng only yields garbled output, so treat any hit from such a file accordingly.");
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
            $"Content Extraction: sidecar {label} binary '{path}' sha256={hash} — hashed and logged before it was run.");
    }

    // tesseract's "tsv" config emits one row per detected element: level, page_num, block_num,
    // par_num, line_num, word_num, left, top, width, height, conf, text (tab-separated). Word rows
    // (level 5) carry real text + a 0-100 confidence; non-word rows use conf==-1 and empty text.
    /// <summary><c>LooksLikeTsv</c> is the shape check the caller's tripwire needs: true once ANY
    /// well-formed 12-column row is seen (the header, or any level row). Plain-text fallback output
    /// — what a tesseract that ignored the TSV request emits — has no tab-delimited 12-column rows
    /// at all, so it comes back false and the caller reports a fault instead of an empty
    /// transcription.</summary>
    private static (string Text, double? Confidence, bool LooksLikeTsv) ParseTsv(string tsv)
    {
        var sb = new StringBuilder();
        var confidences = new List<double>();
        var lastLineKey = "";
        var looksLikeTsv = false;
        foreach (var rawLine in tsv.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (line.Length == 0)
                continue;
            var cols = line.Split('\t');
            if (cols.Length >= 12)
                looksLikeTsv = true;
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
        return (sb.ToString(), confidences.Count > 0 ? confidences.Average() : null, looksLikeTsv);
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
