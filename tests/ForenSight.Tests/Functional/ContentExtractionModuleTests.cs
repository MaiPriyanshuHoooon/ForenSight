using System.IO.Compression;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Document + OCR Content Extraction (Gateway #9, docs/decisions/doc-ocr-content-extraction.md).
/// Covers: the Lab-Mode + explicit-opt-in double gate (§6 hard constraint — Live Triage must be a
/// byte-identical no-op), the Tier-1 managed extractors actually parsing real synthetic
/// PDF/DOCX/RTF/text/EML artifacts, bounded-depth EML attachment recursion, the Q8 hostile-input
/// caps, and the honest Tier-2 OCR degrade when the sidecar tesseract binary is not provisioned
/// (this test host has no sidecar configured, so that path is genuinely exercised, not mocked).
/// </summary>
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class ContentExtractionModuleTests
{
    private static CollectionContext NewContext(string targetPath, bool labMode, bool contentExtraction, string? sidecarBaseDirectory = null) => new()
    {
        TargetPath = targetPath,
        // D-C1: a dedicated subfolder, never the raw OS temp ROOT -- production --output is always a
        // specific report folder, and the exclusion walk treats OutputDirectory as a directory to
        // skip, which would swallow every TempDirectory-based test target if this were the temp root.
        OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOsDetector.Current,
        LabMode = labMode,
        ContentExtractionEnabled = contentExtraction,
        SidecarBaseDirectory = sidecarBaseDirectory ?? Path.Combine(Path.GetTempPath(), "forensight-tests-empty-sidecar-" + Guid.NewGuid().ToString("N")),
    };

    // ---- Lab-Mode + opt-in double gate (§6 hard constraint) ------------------------------------

    [Fact]
    public async Task Live_triage_mode_is_a_true_no_op_even_with_the_flag_on_but_now_discloses_why()
    {
        using var dir = new TempDirectory();
        File.WriteAllText(Path.Combine(dir.Path, "note.txt"), "the quick brown fox");

        var context = NewContext(dir.Path, labMode: false, contentExtraction: true);
        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);

        // Still a TRUE no-op — zero facts, no document body ever opened. FIX (code-review #6): this
        // used to be a silent zero-output no-op; an operator who forgot --lab now gets ONE disclosed
        // footprint line explaining why, instead of wondering why nothing happened.
        Assert.Empty(facts);
        var entry = Assert.Single(context.Footprint.Snapshot());
        Assert.Contains("--content-extraction was passed without --lab", entry.Detail);
    }

    [Fact]
    public async Task Lab_mode_without_the_opt_in_flag_is_a_no_op_but_discloses_why()
    {
        using var dir = new TempDirectory();
        File.WriteAllText(Path.Combine(dir.Path, "note.txt"), "the quick brown fox");

        var context = NewContext(dir.Path, labMode: true, contentExtraction: false);
        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("opt-in, not automatic even in Lab Mode"));
    }

    [Fact]
    public async Task Unsupported_host_os_returns_empty_and_never_throws()
    {
        using var dir = new TempDirectory();
        var context = new CollectionContext
        {
            TargetPath = dir.Path,
            OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Unknown,
            LabMode = true,
            ContentExtractionEnabled = true,
        };

        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);
        Assert.Empty(facts);
    }

    // ---- end-to-end module run: mixed synthetic corpus -----------------------------------------

    [Fact]
    public async Task Enabled_run_extracts_text_from_a_planted_keyword_file_and_never_scores()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "memo.txt");
        File.WriteAllText(path, "Meeting notes: the codeword is PINEAPPLE-EXPRESS-42.");

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("Document Content", fact.SubArtifact);
        Assert.Equal(FactClassification.SystemContextMetric, fact.Classification);
        Assert.Null(fact.Severity); // collectors never score (§0.1)
        Assert.Contains("PINEAPPLE-EXPRESS-42", fact.Fields["text_content"]);
        Assert.Equal("text", fact.Fields["format"]);
        Assert.Equal("plaintext", fact.Fields["extraction_method"]);
        Assert.Equal("true", fact.Fields["sensitive"]);
        Assert.Equal("False", fact.Fields["truncated"], ignoreCase: true);
    }

    [Fact]
    public async Task Emits_source_doc_sha256_matching_the_file_bytes_for_gateway10_staleness()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "memo.txt");
        var bytes = System.Text.Encoding.UTF8.GetBytes("staleness baseline content");
        File.WriteAllBytes(path, bytes);
        var expected = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant();

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var fact = Assert.Single(await new ContentExtractionModule().CollectAsync(context, CancellationToken.None));

        Assert.True(fact.Fields.TryGetValue("source_doc_sha256", out var sha), "content fact carries no source_doc_sha256 (Gateway #10 root-fix).");
        Assert.Equal(expected, sha);
    }

    [Fact]
    public async Task A_single_supported_file_as_target_path_is_extracted_directly()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "single.txt");
        File.WriteAllText(path, "standalone file target");

        var context = NewContext(path, labMode: true, contentExtraction: true);
        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal(path, fact.Fields["path"]);
    }

    [Fact]
    public async Task Unsupported_extensions_are_never_opened()
    {
        using var dir = new TempDirectory();
        File.WriteAllBytes(Path.Combine(dir.Path, "binary.exe"), new byte[] { 0x4D, 0x5A, 1, 2, 3 });

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts);
    }

    // ---- Tier-1 managed extractors, exercised directly against real synthetic artifacts --------

    [Fact]
    public async Task Pdfpig_extracts_text_from_a_real_born_digital_pdf()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "doc.pdf");
        File.WriteAllBytes(path, BuildMinimalPdfBytes("Hello Forensic World"));

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, depth: 0, containerPath: null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("pdf", fact.Fields["format"]);
        Assert.Equal("pdfpig", fact.Fields["extraction_method"]);
        Assert.Contains("Hello Forensic World", fact.Fields["text_content"]);
        Assert.Equal("1", fact.Fields["page_count"]);
        Assert.Null(fact.Fields.GetValueOrDefault("probabilistic_transcription"));
    }

    [Fact]
    public async Task Pdf_text_keeps_a_gap_between_a_footer_line_and_the_email_below_it()
    {
        using var dir = new TempDirectory();
        var path = PdfRenderFixture.Pdf(dir.Path, "notes.pdf", new[] { "Apni Kaksha 1", "mallikx03@gmail.com" }, new[] { "Apni Kaksha 2", "mallikx03@gmail.com" });

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var fact = Assert.Single(await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None));

        var emails = System.Text.RegularExpressions.Regex.Matches(fact.Fields["text_content"]!, @"\S+@\S+").Select(m => m.Value).Distinct();
        Assert.Equal(new[] { "mallikx03@gmail.com" }, emails);
    }

    [Fact]
    public async Task Docx_zip_xml_extracts_the_word_document_body_text()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "letter.docx");
        BuildMinimalDocx(path, "The quantum flux capacitor is ready for review.");

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("docx", fact.Fields["format"]);
        Assert.Equal("ooxml-zip-xml", fact.Fields["extraction_method"]);
        Assert.Contains("quantum flux capacitor", fact.Fields["text_content"]);
    }

    [Fact]
    public async Task Rtf_stripper_removes_control_words_and_the_font_table_keeps_body_text()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "note.rtf");
        const string rtf = @"{\rtf1\ansi\deff0{\fonttbl{\f0 Times New Roman;}}\f0\fs24 Hello \b RTF\b0  World\par Second line.}";
        File.WriteAllText(path, rtf);

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("rtf", fact.Fields["format"]);
        var text = fact.Fields["text_content"]!;
        Assert.Contains("Hello", text);
        Assert.Contains("RTF", text);
        Assert.Contains("World", text);
        Assert.DoesNotContain("Times New Roman", text); // font table group must be skipped
        Assert.DoesNotContain(@"\fonttbl", text);
    }

    [Fact]
    public async Task Eml_extracts_body_and_recurses_into_a_supported_attachment()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "mail.eml");
        BuildEmlWithTextAttachment(path, bodyText: "See attached for details.", attachmentText: "ATTACHMENT-SECRET-CODEWORD-77");

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        Assert.Equal(2, facts.Count);
        var bodyFact = facts.Single(f => f.Fields["format"] == "eml");
        Assert.Contains("See attached for details", bodyFact.Fields["text_content"]);
        Assert.Null(bodyFact.Fields["container_path"]);

        var attachmentFact = facts.Single(f => f.Fields["format"] == "text");
        Assert.Contains("ATTACHMENT-SECRET-CODEWORD-77", attachmentFact.Fields["text_content"]);
        Assert.Equal(path, attachmentFact.Fields["container_path"]);
        Assert.Equal("1", attachmentFact.Fields["container_depth"]);
    }

    [Fact]
    public async Task Legacy_doc_ole2_heuristic_pulls_words_out_of_the_WordDocument_stream()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "old.doc");
        BuildMinimalOle2WithStream(path, "WordDocument", "SURVEILLANCE-TARGET-NAME AVOCADO-99 confirmed on site.");

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("doc", fact.Fields["format"]);
        Assert.Equal("ole2-heuristic", fact.Fields["extraction_method"]);
        Assert.Equal("true", fact.Fields["heuristic_extraction"]);
        Assert.Contains("AVOCADO-99", fact.Fields["text_content"]);
    }

    [Fact]
    public async Task Legacy_ppt_ole2_heuristic_pulls_words_out_of_the_PowerPointDocument_stream()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "old.ppt");
        BuildMinimalOle2WithStream(path, "PowerPoint Document", "Slide notes mention DRAGONFRUIT-OPERATION-7.");

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("ppt", fact.Fields["format"]);
        Assert.Equal("ole2-heuristic", fact.Fields["extraction_method"]);
        Assert.Equal("true", fact.Fields["heuristic_extraction"]);
        Assert.Contains("DRAGONFRUIT-OPERATION-7", fact.Fields["text_content"]);
    }

    // ---- Q8 caps -------------------------------------------------------------------------------

    [Fact]
    public async Task Extracted_text_output_is_capped_and_flagged_truncated()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "huge.txt");
        File.WriteAllText(path, new string('a', ContentExtraction.MaxExtractedTextChars + 5000));

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal(ContentExtraction.MaxExtractedTextChars, fact.Fields["text_content"]!.Length);
        Assert.Equal("True", fact.Fields["truncated"], ignoreCase: true);
    }

    [Fact]
    public async Task Oversized_input_is_never_opened_and_is_footprint_disclosed()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "huge.txt");
        // Sparse-ish allocate without actually writing 200MB+1 bytes of real content to keep the
        // test fast: seek + write one byte at the target length.
        using (var fs = new FileStream(path, FileMode.Create))
        {
            fs.Seek(ContentExtraction.MaxInputBytes + 1, SeekOrigin.Begin);
            fs.WriteByte(0);
        }

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Null(fact.Fields["text_content"]);
        Assert.Contains("cap", fact.Fields["extraction_error"], StringComparison.OrdinalIgnoreCase);
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("input-size cap"));
    }

    [Fact]
    public async Task Corrupt_pdf_parse_failure_names_the_real_parser_error_not_a_bare_wrapper_message()
    {
        // Regression guard for the released-0.9.5 diagnosability gap: TypeInitializationException.Message
        // never names its cause, so a bare `ex.Message` footprint line was useless for every PdfPig
        // failure. Truncating a real PDF mid-object reliably throws PdfDocumentFormatException with a
        // specific "xref"/"trailer" message — proves the footprint/extraction_error carry that detail,
        // not just the exception type name.
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "truncated.pdf");
        var wholePdf = BuildMinimalPdfBytes("Hello Forensic World");
        File.WriteAllBytes(path, wholePdf[..(wholePdf.Length / 2)]);

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true);
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, depth: 0, containerPath: null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Null(fact.Fields["text_content"]);
        Assert.Contains("xref", fact.Fields["extraction_error"], StringComparison.OrdinalIgnoreCase);
        Assert.Contains(context.Footprint.Snapshot(),
            e => e.Detail.Contains("could not be read as pdf") && e.Detail.Contains("xref", StringComparison.OrdinalIgnoreCase));
    }

    // ---- Tier-2 OCR: honest degrade when the sidecar binary is not provisioned -----------------

    [Fact]
    public async Task Image_ocr_degrades_honestly_when_tesseract_sidecar_is_absent()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "scan.png");
        File.WriteAllBytes(path, MinimalPngBytes());

        var context = NewContext(dir.Path, labMode: true, contentExtraction: true); // sidecar dir deliberately doesn't exist
        var facts = await ContentExtraction.ExtractAsync("test", path, context, dir.Path, 0, null, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("image", fact.Fields["format"]);
        Assert.Equal("ocr-tesseract", fact.Fields["extraction_method"]);
        Assert.Null(fact.Fields["text_content"]); // never a fabricated transcription
        Assert.Contains("not provisioned", fact.Fields["extraction_error"]);
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("OCR skipped"));
    }

    /// <summary>
    /// Code-review FIX #1: the sidecar binary-hash disclosure (Gateway #7 M1) used to dedup on a
    /// process-STATIC <c>HashSet</c>, so a second scan in the same process (GUI/test harness)
    /// silently omitted the hash on every scan after the first. The dedup now lives on
    /// <see cref="CollectionContext.DisclosedSidecarBinaries"/> — per RUN, not per process. Proves
    /// it with two INDEPENDENT contexts pointing at the SAME sidecar binary path: both must
    /// disclose the hash, exactly once each, never zero on the second.
    /// </summary>
    [Fact]
    public async Task Sidecar_binary_hash_is_disclosed_on_every_run_not_just_the_first_in_the_process()
    {
        using var sidecarDir = new TempDirectory();
        var ocrDir = Path.Combine(sidecarDir.Path, "ocr");
        Directory.CreateDirectory(Path.Combine(ocrDir, "tessdata"));
        // A placeholder "binary" (not really executable) is enough: DiscloseBinaryOnce hashes it
        // and logs BEFORE the process-spawn attempt, which is free to fail afterward — this test
        // only needs to prove the disclosure itself fires on every run, not a full OCR transcription.
        var binaryName = OperatingSystem.IsWindows() ? "tesseract.exe" : "tesseract";
        File.WriteAllBytes(Path.Combine(ocrDir, binaryName), new byte[] { 1, 2, 3, 4 });

        using var imgDir = new TempDirectory();
        var imagePath = Path.Combine(imgDir.Path, "scan.png");
        File.WriteAllBytes(imagePath, MinimalPngBytes());

        // Two SEPARATE CollectionContext instances = two separate "scans" in the same process
        // (exactly the GUI/test-harness shape the fix targets) — same sidecar path both times.
        var context1 = NewContext(imgDir.Path, labMode: true, contentExtraction: true, sidecarBaseDirectory: sidecarDir.Path);
        var context2 = NewContext(imgDir.Path, labMode: true, contentExtraction: true, sidecarBaseDirectory: sidecarDir.Path);

        await OcrSidecarRunner.OcrImageAsync("test", imagePath, context1, CancellationToken.None);
        await OcrSidecarRunner.OcrImageAsync("test", imagePath, context2, CancellationToken.None);

        Assert.Contains(context1.Footprint.Snapshot(), e => e.Detail.Contains("hashed and logged before it was run"));
        Assert.Contains(context2.Footprint.Snapshot(), e => e.Detail.Contains("hashed and logged before it was run"));
    }

    // ---- EnumerateCandidates walk resilience (real-host bug: one IOException mid-walk used to ---
    // ---- abandon the entire remaining traversal, silently dropping every candidate after it) -----

    [Fact]
    public void A_failing_subtree_costs_only_that_subtree_not_the_rest_of_the_walk()
    {
        // Simulates the real-host bug deterministically instead of depending on a procfs race: the
        // (real, so Directory.Exists passes) root has two fictitious children, "bad" (throws
        // IOException enumerating its files — the shape of the measured `/proc/<pid>/net` EINVAL) and
        // "good" (contains a real candidate). Before the fix, one IOException anywhere in the lazy
        // recursive enumerator aborted the WHOLE walk, so "good"'s file would never have been seen.
        using var dir = new TempDirectory();
        var root = dir.Path;
        var bad = Path.Combine(root, "bad");
        var good = Path.Combine(root, "good");
        var goodFile = Path.Combine(good, "keep-me.txt");
        var footprint = new FootprintLog();

        IEnumerable<string> EnumerateFiles(string d) => d switch
        {
            _ when d == bad => ThrowIoException(bad),
            _ when d == good => new[] { goodFile },
            _ => Array.Empty<string>(),
        };
        IEnumerable<string> EnumerateDirs(string d) => d == root ? new[] { bad, good } : Array.Empty<string>();

        var results = ContentExtractionModule.EnumerateCandidates(root, footprint, "test", HostOs.Linux, EnumerateFiles, EnumerateDirs);

        Assert.Contains(goodFile, results);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains($"'{bad}'") && e.Detail.Contains("rest of the walk") && e.Detail.Contains("continued normally"));

        static IEnumerable<string> ThrowIoException(string path) => throw new IOException($"Invalid argument : '{path}'.");
    }

    [Fact]
    public void AppleDouble_twin_of_an_existing_file_is_skipped_but_an_orphan_is_kept()
    {
        using var dir = new TempDirectory();
        foreach (var n in new[] { "a.pdf", "._a.pdf", "._b.pdf" })
            File.WriteAllText(Path.Combine(dir.Path, n), "x");
        var footprint = new FootprintLog();

        var results = ContentExtractionModule.EnumerateCandidates(dir.Path, footprint, "test", HostOs.Linux)
            .Select(Path.GetFileName).ToList();

        Assert.Contains("a.pdf", results);
        Assert.DoesNotContain("._a.pdf", results);
        Assert.Contains("._b.pdf", results);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("1 macOS side files were skipped"));
    }

    /// <summary>There is no candidate cap, and there must not be one. The old flat 20,000 was reached
    /// on a real macOS sweep by application-support trees and plug-in artwork, so the operator's own
    /// Downloads and Desktop pictures were never enumerated — a scan that looks complete and is
    /// missing the evidence. Pinned with far more candidates than that old ceiling.</summary>
    [Fact]
    public void EnumerateCandidates_has_no_ceiling_on_how_many_files_it_will_return()
    {
        using var dir = new TempDirectory();
        var root = dir.Path;
        var files = Enumerable.Range(0, 25_000).Select(i => Path.Combine(root, $"doc-{i}.txt")).ToArray();

        var results = ContentExtractionModule.EnumerateCandidates(
            root, new FootprintLog(), "test", HostOs.Linux,
            d => d == root ? files : Array.Empty<string>(),
            _ => Array.Empty<string>());

        Assert.Equal(files.Length, results.Count);
    }

    [Fact]
    public void Pseudo_filesystem_roots_are_pruned_before_traversal_on_linux_but_not_other_os()
    {
        // Direct unit coverage of the taxonomy rule (no filesystem needed): /proc etc. are pruned on
        // Linux, an explicit --target of /proc itself is still honoured, and other OSes never prune
        // (there is nothing to gate — HostOs is a plain parameter here, not runtime detection).
        Assert.True(SystemPathExclusions.IsPseudoFilesystemRoot("/proc", "/", HostOs.Linux));
        Assert.True(SystemPathExclusions.IsPseudoFilesystemRoot("/sys", "/", HostOs.Linux));
        Assert.True(SystemPathExclusions.IsPseudoFilesystemRoot("/dev", "/", HostOs.Linux));
        Assert.True(SystemPathExclusions.IsPseudoFilesystemRoot("/run", "/", HostOs.Linux));
        Assert.False(SystemPathExclusions.IsPseudoFilesystemRoot("/proc", "/proc", HostOs.Linux)); // explicit target wins
        Assert.False(SystemPathExclusions.IsPseudoFilesystemRoot("/proc", "/", HostOs.Windows));
        Assert.False(SystemPathExclusions.IsPseudoFilesystemRoot("/proc", "/", HostOs.MacOS));
    }

    [Fact]
    public void EnumerateCandidates_never_lists_proc_on_linux_and_discloses_the_prune()
    {
        // Integration-level check that the walk itself, not just the taxonomy predicate, prunes
        // /proc: the stub throws if EnumerateFiles is ever called for it, proving Walk short-circuits
        // before listing anything inside — this is what removes the EINVAL race entirely, not merely
        // filtering its output after the fact.
        const string root = "/";
        var footprint = new FootprintLog();

        IEnumerable<string> EnumerateFiles(string dir) =>
            dir == "/proc" ? throw new InvalidOperationException("must never enumerate /proc") : Array.Empty<string>();
        IEnumerable<string> EnumerateDirs(string dir) => dir == root ? new[] { "/proc" } : Array.Empty<string>();

        var results = ContentExtractionModule.EnumerateCandidates(root, footprint, "test", HostOs.Linux, EnumerateFiles, EnumerateDirs);

        Assert.Empty(results);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("pseudo-filesystem root") && e.Detail.Contains("/proc"));
    }

    [Fact]
    public void EnumerateCandidates_does_not_prune_proc_on_a_non_linux_host()
    {
        // Same shape as above but hostOs = Windows: the stub for "/proc" must actually be reached
        // (returns a fake candidate) rather than pruned, proving the pseudo-fs gate is Linux-only.
        const string root = "/";
        var footprint = new FootprintLog();

        IEnumerable<string> EnumerateFiles(string dir) => dir == "/proc" ? new[] { "/proc/fake.txt" } : Array.Empty<string>();
        IEnumerable<string> EnumerateDirs(string dir) => dir == root ? new[] { "/proc" } : Array.Empty<string>();

        // fake.txt has no ContentExtraction.FormatFor match (no supported extension), so it's
        // filtered out downstream anyway — the assertion that matters is the ABSENCE of a prune
        // disclosure, proving the walk actually descended into "/proc" on this host.
        ContentExtractionModule.EnumerateCandidates(root, footprint, "test", HostOs.Windows, EnumerateFiles, EnumerateDirs);

        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("pseudo-filesystem root"));
    }

    // D-C1: the resolved sidecar/output root, wherever it sits under --target, is never walked.
    [Fact]
    public void EnumerateCandidates_never_lists_the_sidecar_or_output_root()
    {
        using var rootDir = new TempDirectory();
        var root = rootDir.Path;
        var sidecar = Path.Combine(root, "sidecar");
        var output = Path.Combine(root, "out", "OUT-001");
        var footprint = new FootprintLog();

        IEnumerable<string> EnumerateFiles(string dir) =>
            dir == sidecar || dir == output
                ? throw new InvalidOperationException("must never enumerate an excluded root")
                : Array.Empty<string>();
        IEnumerable<string> EnumerateDirs(string dir) =>
            dir == root ? new[] { sidecar, output } : Array.Empty<string>();

        var results = ContentExtractionModule.EnumerateCandidates(
            root, footprint, "test", HostOs.Linux, EnumerateFiles, EnumerateDirs,
            excludedRoots: new[] { sidecar, output });

        Assert.Empty(results);
        var detail = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("sidecar base directory"));
        Assert.Contains(sidecar, detail.Detail);
        Assert.Contains(output, detail.Detail);
    }

    // D-C1 counterpart: no excludedRoots means nothing is pruned by this mechanism.
    [Fact]
    public void EnumerateCandidates_walks_normally_when_no_roots_are_excluded()
    {
        using var rootDir = new TempDirectory();
        var root = rootDir.Path;
        var footprint = new FootprintLog();

        IEnumerable<string> EnumerateFiles(string dir) => dir == root ? new[] { Path.Combine(root, "note.txt") } : Array.Empty<string>();
        IEnumerable<string> EnumerateDirs(string dir) => Array.Empty<string>();

        var results = ContentExtractionModule.EnumerateCandidates(root, footprint, "test", HostOs.Linux, EnumerateFiles, EnumerateDirs);

        Assert.Contains(Path.Combine(root, "note.txt"), results);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("sidecar base directory"));
    }

    // ---- helpers --------------------------------------------------------------------------------

    /// <summary>Hand-builds a byte-exact, correctly cross-referenced minimal single-page PDF (no
    /// PDF-writer library in this dependency set — PdfPig is read-only) with one Tj text-showing
    /// operator, so the Tier-1 PdfPig path is exercised against a REAL PDF, not a mock.</summary>
    // internal (not private): reused by ContentExtractionHardeningTests' LOW-2 concurrent-reader test.
    internal static byte[] BuildMinimalPdfBytes(string text)
    {
        var escaped = text.Replace("\\", "\\\\").Replace("(", "\\(").Replace(")", "\\)");
        var objs = new[]
        {
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 300 300] /Contents 5 0 R >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        };
        var streamBody = $"BT /F1 24 Tf 20 100 Td ({escaped}) Tj ET";
        var streamObjContent = $"<< /Length {Encoding.ASCII.GetByteCount(streamBody)} >>\nstream\n{streamBody}\nendstream";

        var sb = new StringBuilder();
        sb.Append("%PDF-1.4\n");
        var offsets = new List<int>();
        for (var i = 0; i < objs.Length; i++)
        {
            offsets.Add(Encoding.ASCII.GetByteCount(sb.ToString()));
            sb.Append($"{i + 1} 0 obj\n{objs[i]}\nendobj\n");
        }
        offsets.Add(Encoding.ASCII.GetByteCount(sb.ToString())); // object 5 (the content stream)
        sb.Append($"5 0 obj\n{streamObjContent}\nendobj\n");

        var xrefOffset = Encoding.ASCII.GetByteCount(sb.ToString());
        sb.Append("xref\n0 6\n0000000000 65535 f \n");
        foreach (var off in offsets)
            sb.Append($"{off:D10} 00000 n \n");
        sb.Append("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n").Append(xrefOffset).Append("\n%%EOF");

        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static void BuildMinimalDocx(string path, string bodyText)
    {
        using var stream = new FileStream(path, FileMode.Create);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Create);
        var entry = archive.CreateEntry("word/document.xml");
        using var writer = new StreamWriter(entry.Open());
        writer.Write(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">" +
            "<w:body><w:p><w:r><w:t>" + System.Security.SecurityElement.Escape(bodyText) + "</w:t></w:r></w:p></w:body>" +
            "</w:document>");
    }

    private static void BuildEmlWithTextAttachment(string path, string bodyText, string attachmentText)
    {
        var message = new MimeKit.MimeMessage();
        message.From.Add(new MimeKit.MailboxAddress("Sender", "sender@example.test"));
        message.To.Add(new MimeKit.MailboxAddress("Recipient", "recipient@example.test"));
        message.Subject = "Test";

        var builder = new MimeKit.BodyBuilder { TextBody = bodyText };
        builder.Attachments.Add("notes.txt", Encoding.UTF8.GetBytes(attachmentText), MimeKit.ContentType.Parse("text/plain"));
        message.Body = builder.ToMessageBody();

        message.WriteTo(path);
    }

    /// <summary>Builds a real OLE2/CFB container (via OpenMcdf's own writer) with one named stream
    /// holding UTF-16LE text — the same shape a genuine .doc's "WordDocument" / .ppt's "PowerPoint
    /// Document" stream takes for the bounded printable-run heuristic to scan.</summary>
    private static void BuildMinimalOle2WithStream(string path, string streamName, string text)
    {
        using var cf = new OpenMcdf.CompoundFile();
        var stream = cf.RootStorage.AddStream(streamName);
        stream.SetData(Encoding.Unicode.GetBytes(text)); // UTF-16LE, matching real Word/PPT storage
        cf.SaveAs(path);
    }

    private static byte[] MinimalPngBytes()
    {
        // A real (tiny, 1x1 transparent pixel) PNG — valid magic + minimal IHDR/IDAT/IEND chunks —
        // so the extension-dispatch and OCR-invocation path see a genuine PNG file, not garbage
        // bytes that would fail for the wrong reason if a sidecar ever WERE present.
        const string base64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
        return Convert.FromBase64String(base64);
    }
}
